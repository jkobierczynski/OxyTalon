//! The Collaborator view: OAST as a testing tool. Set up the provider,
//! mint payloads (a callback URL, DNS name and e-mail address) tied to a
//! flow, job or finding, copy them into a test, and watch DNS lookups,
//! HTTP requests and SMTP conversations arrive, with the payload, scan
//! rule and request each belongs to. Active scans' payloads are listed
//! too; a callback after the scan ended is marked late.
//!
//! The daemon mints, watches and stores; this view only asks and draws.
//! A callback's raw text is whatever the caller sent: shown as plain text.

use std::time::{Duration, Instant};

use egui::{Color32, RichText};
use oxytalon_api::pb;
use serde_json::Value;

use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::{ApiError, Reply};

/// Rows kept and asked for.
const MAX_ROWS: u32 = 1000;
/// Reload at most this often while callbacks arrive.
const RELOAD: Duration = Duration::from_millis(700);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    All,
    Manual,
    Active,
}

pub struct CollabUi {
    loaded: bool,
    stale: bool,
    last_load: Option<Instant>,
    status: Option<pb::OastStatusReply>,
    // Settings form.
    provider: String,
    servers: String,
    public_url: String,
    listen: String,
    wildcard: bool,
    allow_remote: bool,
    dns_domain: String,
    dns_listen: String,
    /// Answer addresses, separated by commas or spaces.
    dns_answer: String,
    configuring: bool,
    // New payload form.
    label: String,
    note: String,
    flow_id: i64,
    job_id: i64,
    finding_id: i64,
    minting: bool,
    /// The payload just minted.
    minted: Option<Value>,
    payloads: Vec<Value>,
    interactions: Vec<Value>,
    source: Source,
    hit_only: bool,
    /// Show only this payload's callbacks.
    payload_filter: Option<String>,
    selected: Option<i64>,
    /// Callbacks that arrived while another view was shown.
    pub unseen: u32,
    error: Option<String>,
}

impl CollabUi {
    /// Ask for the lists again when the view is next shown.
    pub(super) fn reload(&mut self) {
        self.loaded = false;
    }
}

impl Default for CollabUi {
    fn default() -> Self {
        CollabUi {
            loaded: false,
            stale: false,
            last_load: None,
            status: None,
            provider: "interactsh".into(),
            servers: String::new(),
            public_url: String::new(),
            listen: "127.0.0.1:8081".into(),
            wildcard: false,
            allow_remote: false,
            dns_domain: String::new(),
            dns_listen: String::new(),
            dns_answer: String::new(),
            configuring: false,
            label: String::new(),
            note: String::new(),
            flow_id: 0,
            job_id: 0,
            finding_id: 0,
            minting: false,
            minted: None,
            payloads: Vec::new(),
            interactions: Vec::new(),
            source: Source::All,
            hit_only: false,
            payload_filter: None,
            selected: None,
            unseen: 0,
            error: None,
        }
    }
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// `hh:mm:ss` (UTC) of a time in ms, with the date when not today.
pub(super) fn clock(ms: i64) -> String {
    if ms <= 0 {
        return "-".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let secs = ms / 1000;
    let t = format!(
        "{:02}:{:02}:{:02}",
        secs.rem_euclid(86_400) / 3600,
        secs.rem_euclid(3600) / 60,
        secs.rem_euclid(60)
    );
    let days_ago = (now / 1000).div_euclid(86_400) - secs.div_euclid(86_400);
    if days_ago == 0 {
        t
    } else {
        format!("{days_ago}d ago {t}")
    }
}

fn delay(ms: i64) -> String {
    match ms {
        ..0 => "-".into(),
        0..1000 => format!("{ms} ms"),
        1000..120_000 => format!("{:.1} s", ms as f64 / 1000.0),
        120_000..7_200_000 => format!("{} min", ms / 60_000),
        _ => format!("{} h", ms / 3_600_000),
    }
}

fn kind_color(kind: &str) -> Color32 {
    match kind {
        "dns" => BLUE,
        "http" | "https" => GREEN,
        "smtp" => AMBER,
        _ => Color32::GRAY,
    }
}

/// What a payload or callback belongs to: label, flow, job, rule, point.
fn belongs(v: &Value) -> String {
    let mut out = Vec::new();
    if let Some(l) = v["label"].as_str() {
        out.push(l.chars().take(60).collect::<String>());
    }
    for (k, name) in [
        ("flow_id", "flow"),
        ("job_id", "job"),
        ("finding_id", "finding"),
    ] {
        if let Some(n) = v[k].as_i64() {
            out.push(format!("{name} #{n}"));
        }
    }
    if let Some(r) = v["rule_id"].as_str() {
        out.push(r.to_string());
    }
    if let Some(p) = v["param"].as_str() {
        out.push(p.to_string());
    }
    out.join(" · ")
}

/// Printable text: control characters (escape sequences) shown as `·`.
fn printable(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '·'
            } else {
                c
            }
        })
        .collect()
}

/// A label cut to `width` points, so a grid column keeps its size.
pub(super) fn fixed(ui: &mut egui::Ui, width: f32, text: RichText) -> egui::Response {
    ui.scope(|ui| {
        ui.set_min_width(width);
        ui.set_max_width(width);
        ui.add(egui::Label::new(text).truncate())
    })
    .inner
}

fn opt_id(n: i64) -> Option<i64> {
    (n > 0).then_some(n)
}

impl App {
    pub(super) fn collab_reset(&mut self) {
        let old = std::mem::take(&mut self.collab);
        self.collab = CollabUi {
            source: old.source,
            hit_only: old.hit_only,
            ..CollabUi::default()
        };
    }

    pub(super) fn collab_event(&mut self, kind: &pb::event::Kind) {
        if let pb::event::Kind::OastInteraction(e) = kind {
            self.collab.stale = true;
            if self.view != View::Collaborator {
                self.collab.unseen += 1;
            }
            self.log.info(format!(
                "OAST callback: {} from {} for payload {}{}{}",
                e.kind,
                e.remote_addr,
                e.payload_id,
                e.label.as_deref().map_or(String::new(), |l| format!(
                    " ({})",
                    l.chars().take(60).collect::<String>()
                )),
                if e.late { ", late" } else { "" }
            ));
        }
    }

    /// Mint a payload tied to flow `id` (from History).
    pub(super) fn collab_from_flow(&mut self, id: i64) {
        self.collab.flow_id = id;
        self.view = View::Collaborator;
    }

    pub(super) fn collab_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Collaborator || !self.backend.is_connected() {
            return;
        }
        let c = &mut self.collab;
        c.unseen = 0;
        if !c.loaded {
            c.loaded = true;
            c.last_load = Some(Instant::now());
            self.backend.oast_status();
            self.backend.oast_payloads(MAX_ROWS);
            self.backend.oast_interactions(None, MAX_ROWS);
            return;
        }
        if !c.stale {
            return;
        }
        match c.last_load.map(|t| t.elapsed()) {
            Some(e) if e < RELOAD => ctx.request_repaint_after(RELOAD - e),
            _ => {
                c.stale = false;
                c.last_load = Some(Instant::now());
                let after = c.interactions.last().and_then(|i| i["id"].as_i64());
                self.backend.oast_interactions(after.or(Some(0)), MAX_ROWS);
                self.backend.oast_payloads(MAX_ROWS);
            }
        }
    }

    pub(super) fn collab_reply(&mut self, r: Reply) {
        let c = &mut self.collab;
        match r {
            Reply::OastStatus(st) => {
                if let Some(set) = &st.settings
                    && set.provider != "off"
                {
                    c.provider = set.provider.clone();
                    c.servers = set.servers.join("\n");
                    c.public_url = set.public_url.clone();
                    if !set.listen.is_empty() {
                        c.listen = set.listen.clone();
                    }
                    c.wildcard = set.wildcard;
                    c.allow_remote = set.allow_remote;
                    c.dns_domain = set.dns_domain.clone();
                    c.dns_listen = set.dns_listen.clone();
                    c.dns_answer = set.dns_answer.join(", ");
                }
                c.status = Some(*st);
            }
            Reply::OastConfigured(set) => {
                c.configuring = false;
                c.error = None;
                self.log
                    .info(format!("OAST provider set to {}", set.provider));
                self.backend.oast_status();
                self.backend.oast_payloads(MAX_ROWS);
            }
            Reply::OastMinted(p) => {
                c.minting = false;
                c.error = None;
                self.log
                    .info(format!("OAST payload minted: {}", s(&p["url"])));
                c.payloads.insert(0, (*p).clone());
                c.minted = Some(*p);
                self.backend.oast_status();
            }
            Reply::OastPayloads(list) => c.payloads = list,
            Reply::OastInteractions(after, list) => {
                if after.is_none() {
                    c.interactions = list;
                } else {
                    c.interactions.extend(list);
                    let n = c.interactions.len();
                    if n > MAX_ROWS as usize {
                        c.interactions.drain(..n - MAX_ROWS as usize);
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn collab_error(&mut self, op: &str, err: &ApiError) -> bool {
        let msg = format!("[{}] {}", err.code, err.message);
        let c = &mut self.collab;
        match op {
            "ConfigureOast" => c.configuring = false,
            "OastNewPayload" => c.minting = false,
            "OastStatus" | "OastListPayloads" | "OastListInteractions" => {}
            _ => return false,
        }
        c.error = Some(msg);
        true
    }

    pub(super) fn collab_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("collab-form")
            .resizable(true)
            .default_size(370.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("collab-form-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.collab_form(ui));
            });
        let selected = self.collab.selected.and_then(|id| {
            self.collab
                .interactions
                .iter()
                .find(|i| i["id"] == id)
                .cloned()
        });
        let has_raw = selected.is_some();
        if let Some(i) = selected {
            crate::panes::Pane::bottom("collab-raw")
                .resizable(true)
                .default_size(260.0)
                .show(ui, |ui| self.collab_raw(ui, &i));
        }
        let rest = |this: &mut Self, ui: &mut egui::Ui| {
            crate::panes::Pane::top("collab-payloads")
                .resizable(true)
                .default_size(250.0)
                .show(ui, |ui| this.collab_payloads(ui));
            crate::panes::rest(ui, "collab-payloads", true, |ui| {
                this.collab_interactions(ui)
            });
        };
        if has_raw {
            crate::panes::rest(ui, "collab-raw", true, |ui| rest(self, ui));
        } else {
            rest(self, ui);
        }
    }

    fn collab_form(&mut self, ui: &mut egui::Ui) {
        let selected_flow = self.selected_flow;
        let c = &mut self.collab;
        let off = c
            .status
            .as_ref()
            .and_then(|s| s.settings.as_ref())
            .is_none_or(|s| s.provider == "off");
        ui.heading("Collaborator");
        ui.label(
            RichText::new(
                "Out-of-band payloads: put one in a request; every DNS lookup, HTTP request or \
                 SMTP conversation it causes shows up here, also days later.",
            )
            .weak(),
        );
        ui.add_space(crate::panes::z(6.0));
        if let Some(st) = &c.status {
            let set = st.settings.clone().unwrap_or_default();
            ui.horizontal_wrapped(|ui| {
                ui.strong("OAST");
                if off {
                    ui.label(RichText::new("off").color(AMBER));
                } else {
                    ui.label(&set.provider);
                    match (&st.backend, st.running) {
                        (Some(b), true) => {
                            ui.label(RichText::new(format!("● {b}")).color(GREEN));
                        }
                        _ => {
                            ui.label(RichText::new("starts on first use").weak());
                        }
                    }
                }
            });
            if let Some(l) = &st.listening {
                ui.label(RichText::new(format!("listener bound to {l}")).weak());
            }
            if let Some(d) = &st.dns {
                for (i, line) in dns_lines(d).into_iter().enumerate() {
                    let text = RichText::new(line);
                    ui.label(if i == 2 && d.last_query_ms.is_none() {
                        text.color(AMBER).small()
                    } else {
                        text.weak()
                    });
                }
            }
            if let Some(n) = &set.note {
                ui.label(RichText::new(n).color(AMBER).small());
            }
            if let Some(e) = &st.error {
                ui.label(RichText::new(e).color(RED));
            }
        }
        if c.status.is_none() {
            ui.spinner();
            return;
        }
        egui::CollapsingHeader::new(if off { "Provider" } else { "Provider settings" })
            .id_salt(("collab-provider", off))
            .default_open(off)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.radio_value(&mut c.provider, "interactsh".into(), "interactsh")
                        .on_hover_text("DNS, HTTP, SMTP and more through an interactsh server");
                    ui.radio_value(&mut c.provider, "self-hosted".into(), "self-hosted")
                        .on_hover_text("An HTTP listener the daemon runs (on a VPS: --allow-remote in the CLI)");
                    ui.radio_value(&mut c.provider, "off".into(), "off");
                });
                match c.provider.as_str() {
                    "interactsh" => {
                        ui.label("Servers, one per line (empty: the public ones)");
                        ui.add(
                            egui::TextEdit::multiline(&mut c.servers)
                                .desired_rows(2)
                                .hint_text("oast.example.com")
                                .font(egui::TextStyle::Monospace),
                        );
                        ui.label(
                            RichText::new(
                                "Public servers are run by a third party; use your own for \
                                 client work. A server token is set with the CLI.",
                            )
                            .weak()
                            .small(),
                        );
                    }
                    "self-hosted" => {
                        ui.horizontal(|ui| {
                            ui.label("Public URL");
                            ui.add(
                                egui::TextEdit::singleline(&mut c.public_url)
                                    .hint_text("http://oast.example.com"),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.label("Listen on");
                            ui.add(egui::TextEdit::singleline(&mut c.listen).desired_width(crate::panes::z(150.0)));
                        });
                        ui.add_enabled(
                            c.dns_domain.trim().is_empty(),
                            egui::Checkbox::new(&mut c.wildcard, "Wildcard domain: ids in the host name"),
                        )
                        .on_hover_text("*.{public host} reaches the listener; needed for host-only payloads (implied by a DNS zone)");
                        ui.checkbox(&mut c.allow_remote, "Allow remote clients")
                            .on_hover_text("Needed to listen on an address that is not loopback, e.g. a VPS's public address");
                        ui.add_space(crate::panes::z(4.0));
                        ui.label(RichText::new("DNS callbacks (optional): a zone delegated to this server with an NS record").weak());
                        egui::Grid::new("collab-dns").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                            ui.label("DNS zone");
                            ui.add(
                                egui::TextEdit::singleline(&mut c.dns_domain)
                                    .hint_text("oast.example.com (the public URL's host)")
                                    .desired_width(crate::panes::z(240.0)),
                            );
                            ui.end_row();
                            ui.label("DNS listen on");
                            ui.add(
                                egui::TextEdit::singleline(&mut c.dns_listen)
                                    .hint_text("203.0.113.7:53")
                                    .desired_width(crate::panes::z(240.0)),
                            );
                            ui.end_row();
                            ui.label("Answer with");
                            ui.add(
                                egui::TextEdit::singleline(&mut c.dns_answer)
                                    .hint_text("the DNS listen address; or IPv4, IPv6")
                                    .desired_width(crate::panes::z(240.0)),
                            )
                            .on_hover_text("What every name in the zone resolves to: the server's public IPv4 and/or IPv6 address");
                            ui.end_row();
                        });
                    }
                    _ => {}
                }
                if ui
                    .add_enabled(!c.configuring, egui::Button::new("Apply"))
                    .on_hover_text("Restarts OAST with these settings; payloads are kept")
                    .clicked()
                {
                    c.configuring = true;
                    self.backend.configure_oast(configure_request(c));
                }
            });
        ui.separator();
        ui.strong("New payload");
        egui::Grid::new("collab-new")
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label("Label");
                ui.add(
                    egui::TextEdit::singleline(&mut c.label)
                        .hint_text("blind XSS in the support form")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
                ui.label("Note");
                ui.add(egui::TextEdit::singleline(&mut c.note).desired_width(f32::INFINITY));
                ui.end_row();
                ui.label("Flow #");
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(&mut c.flow_id).range(0..=i64::MAX));
                    if let Some(id) = selected_flow
                        && ui
                            .small_button("selected")
                            .on_hover_text(format!("Flow #{id}, selected in History"))
                            .clicked()
                    {
                        c.flow_id = id;
                    }
                });
                ui.end_row();
                ui.label("Job #");
                ui.add(egui::DragValue::new(&mut c.job_id).range(0..=i64::MAX));
                ui.end_row();
                ui.label("Finding #");
                ui.add(egui::DragValue::new(&mut c.finding_id).range(0..=i64::MAX));
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!c.minting && !off, egui::Button::new("Generate"))
                .on_hover_text("Mint a unique payload and watch it; sends nothing to any target")
                .clicked()
            {
                c.minting = true;
                let text = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
                self.backend.oast_new_payload(pb::OastNewPayloadRequest {
                    label: text(&c.label),
                    note: text(&c.note),
                    flow_id: opt_id(c.flow_id),
                    job_id: opt_id(c.job_id),
                    finding_id: opt_id(c.finding_id),
                });
            }
            if c.minting {
                ui.spinner();
            }
            if off {
                ui.label(RichText::new("set a provider first").weak());
            }
        });
        if let Some(e) = &c.error {
            ui.label(RichText::new(e).color(RED));
        }
        if let Some(p) = &c.minted {
            ui.add_space(crate::panes::z(6.0));
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(RichText::new(format!("Payload {}", s(&p["id"]))).strong());
                let row = |ui: &mut egui::Ui, name: &str, value: &str, tip: &str| {
                    ui.horizontal(|ui| {
                        if ui.small_button("Copy").on_hover_text(tip).clicked() {
                            ui.ctx().copy_text(value.to_string());
                        }
                        ui.label(RichText::new(name).weak());
                        ui.add(egui::Label::new(RichText::new(value).monospace()).truncate());
                    });
                };
                row(
                    ui,
                    "url  ",
                    s(&p["url"]),
                    "Any HTTP request to it is recorded",
                );
                if let Some(d) = p["dns"].as_str() {
                    row(
                        ui,
                        "dns  ",
                        d,
                        "A lookup of this name (or a request to it) is recorded",
                    );
                }
                if let Some(e) = p["email"].as_str() {
                    row(ui, "email", e, "Mail to this address is recorded (SMTP)");
                }
                let protocols: Vec<&str> = p["protocols"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                ui.label(
                    RichText::new(format!("receives: {}", protocols.join(", ")))
                        .weak()
                        .small(),
                );
            });
        }
    }

    fn collab_payloads(&mut self, ui: &mut egui::Ui) {
        let c = &mut self.collab;
        ui.horizontal(|ui| {
            ui.strong(format!("Payloads ({})", c.payloads.len()));
            ui.radio_value(&mut c.source, Source::All, "all");
            ui.radio_value(&mut c.source, Source::Manual, "minted here");
            ui.radio_value(&mut c.source, Source::Active, "active scans");
            ui.checkbox(&mut c.hit_only, "with callbacks");
            if ui.small_button("⟳").on_hover_text("Reload").clicked() {
                c.loaded = false;
            }
        });
        let rows: Vec<&Value> = c
            .payloads
            .iter()
            .filter(|p| match c.source {
                Source::All => true,
                Source::Manual => s(&p["source"]) == "manual",
                Source::Active => s(&p["source"]) == "active",
            })
            .filter(|p| !c.hit_only || p["interactions"].as_u64().unwrap_or(0) > 0)
            .collect();
        let mut pick: Option<Option<String>> = None;
        let mut copy: Option<String> = None;
        egui::ScrollArea::vertical()
            .id_salt("collab-payloads-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                egui::Grid::new("collab-payloads-grid")
                    .num_columns(6)
                    .striped(true)
                    .spacing([12.0, 3.0])
                    .show(ui, |ui| {
                        for h in [
                            "Hits",
                            "Payload",
                            "Source",
                            "Created",
                            "Last callback",
                            "For",
                        ] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for p in rows {
                            let id = s(&p["id"]).to_string();
                            let hits = p["interactions"].as_u64().unwrap_or(0);
                            ui.label(
                                RichText::new(hits.to_string())
                                    .monospace()
                                    .color(if hits > 0 { GREEN } else { Color32::GRAY }),
                            );
                            let on = c.payload_filter.as_deref() == Some(id.as_str());
                            let r = ui
                                .selectable_label(on, RichText::new(s(&p["url"])).monospace())
                                .on_hover_text(format!(
                                    "Click: show only its callbacks\n{}{}",
                                    if p["live"].as_bool() == Some(true) {
                                        "watched now"
                                    } else {
                                        "not live in this OAST session"
                                    },
                                    p["target"]
                                        .as_str()
                                        .map_or(String::new(), |t| format!("\nsent in {t}"))
                                ));
                            if r.clicked() {
                                pick = Some(if on { None } else { Some(id.clone()) });
                            }
                            r.context_menu(|ui| {
                                if ui.button("Copy URL").clicked() {
                                    copy = Some(s(&p["url"]).to_string());
                                    ui.close();
                                }
                                if let Some(d) = p["dns"].as_str()
                                    && ui.button("Copy DNS name").clicked()
                                {
                                    copy = Some(d.to_string());
                                    ui.close();
                                }
                                if let Some(e) = p["email"].as_str()
                                    && ui.button("Copy e-mail address").clicked()
                                {
                                    copy = Some(e.to_string());
                                    ui.close();
                                }
                            });
                            ui.label(s(&p["source"]));
                            ui.label(clock(p["created_ms"].as_i64().unwrap_or(0)));
                            ui.label(p["last_ms"].as_i64().map_or("-".into(), clock));
                            let mut tied = belongs(p);
                            if p["finding_pending"].as_bool() == Some(true) {
                                tied.push_str(" · waiting: a callback raises the finding");
                            }
                            ui.label(tied);
                            ui.end_row();
                        }
                    });
            });
        if let Some(p) = pick {
            c.payload_filter = p;
        }
        if let Some(t) = copy {
            ui.ctx().copy_text(t);
        }
    }

    fn collab_interactions(&mut self, ui: &mut egui::Ui) {
        let c = &mut self.collab;
        ui.horizontal(|ui| {
            ui.strong("Callbacks");
            match &c.payload_filter {
                Some(id) => {
                    ui.label(RichText::new(format!("of payload {id}")).monospace());
                    if ui.small_button("✕ all").clicked() {
                        c.payload_filter = None;
                    }
                }
                None => {
                    ui.label(
                        RichText::new(format!("({}, newest last)", c.interactions.len())).weak(),
                    );
                }
            }
        });
        let rows: Vec<&Value> = c
            .interactions
            .iter()
            .filter(|i| {
                c.payload_filter
                    .as_deref()
                    .is_none_or(|p| s(&i["payload_id"]) == p)
            })
            .collect();
        if rows.is_empty() {
            ui.label(
                RichText::new(
                    "No callbacks yet. Generate a payload, put its URL, DNS name or e-mail \
                     address in a request, and send it.",
                )
                .weak(),
            );
            return;
        }
        let keys = crate::nav::ListNav::begin(
            ui,
            rows.iter().map(|i| i["id"].as_i64().unwrap_or(0)),
            c.selected,
        );
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("collab-interactions-scroll")
            .auto_shrink(false)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                egui::Grid::new("collab-interactions-grid")
                    .num_columns(7)
                    .striped(true)
                    .spacing([12.0, 3.0])
                    .show(ui, |ui| {
                        for h in [
                            "#",
                            "Time (UTC)",
                            "Kind",
                            "From",
                            "After",
                            "For",
                            "First line",
                        ] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for i in rows {
                            let id = i["id"].as_i64().unwrap_or(0);
                            let r = ui.selectable_label(c.selected == Some(id), id.to_string());
                            keys.row(id, &r);
                            if r.clicked() {
                                pick = Some(id);
                            }
                            ui.label(clock(i["at_ms"].as_i64().unwrap_or(0)));
                            let kind = s(&i["kind"]);
                            ui.label(RichText::new(kind).color(kind_color(kind)).strong());
                            ui.label(RichText::new(s(&i["remote_addr"])).monospace());
                            let late = i["late"].as_bool() == Some(true);
                            let after = ui.label(
                                RichText::new(format!(
                                    "{}{}",
                                    delay(i["delay_ms"].as_i64().unwrap_or(-1)),
                                    if late { " · late" } else { "" }
                                ))
                                .color(if late {
                                    AMBER
                                } else {
                                    ui.visuals().text_color()
                                }),
                            );
                            if late {
                                after.on_hover_text(
                                    "Arrived after the scan stopped polling: correlated with the \
                                     attempt that sent the payload",
                                );
                            }
                            let tied = belongs(i);
                            fixed(
                                ui,
                                260.0,
                                if tied.is_empty() {
                                    RichText::new(s(&i["payload_id"])).monospace()
                                } else {
                                    RichText::new(tied)
                                },
                            )
                            .on_hover_text(format!("payload {}", s(&i["payload_id"])));
                            let first = s(&i["raw"])
                                .lines()
                                .find(|l| !l.trim().is_empty())
                                .unwrap_or("")
                                .chars()
                                .take(120)
                                .collect::<String>();
                            ui.add(
                                egui::Label::new(RichText::new(printable(&first)).monospace())
                                    .truncate(),
                            );
                            ui.end_row();
                        }
                    });
            });
        if let Some(id) = pick {
            c.selected = if c.selected == Some(id) {
                None
            } else {
                Some(id)
            };
        }
    }

    fn collab_raw(&mut self, ui: &mut egui::Ui, i: &Value) {
        let mut close = false;
        let mut open_flow = None;
        ui.horizontal_wrapped(|ui| {
            let kind = s(&i["kind"]);
            ui.label(
                RichText::new(kind.to_uppercase())
                    .color(kind_color(kind))
                    .strong(),
            );
            ui.label(format!(
                "#{} from {} at {} UTC, {} after the payload was minted",
                i["id"],
                s(&i["remote_addr"]),
                clock(i["at_ms"].as_i64().unwrap_or(0)),
                delay(i["delay_ms"].as_i64().unwrap_or(-1))
            ));
            if i["late"].as_bool() == Some(true) {
                ui.label(RichText::new("late").color(AMBER));
            }
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(s(&i["raw"]).to_string());
            }
            if ui.small_button("✕").clicked() {
                close = true;
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("payload {}", s(&i["payload_id"])))
                    .monospace()
                    .weak(),
            );
            let tied = belongs(i);
            if !tied.is_empty() {
                ui.label(tied);
            }
            if let Some(t) = i["target"].as_str() {
                ui.label(RichText::new(format!("sent in {t}")).weak());
            }
            if let Some(f) = i["flow_id"].as_i64()
                && ui.small_button(format!("Open flow #{f}")).clicked()
            {
                open_flow = Some(f);
            }
        });
        ui.label(
            RichText::new("What the caller sent (untrusted):")
                .weak()
                .small(),
        );
        egui::ScrollArea::both()
            .id_salt("collab-raw-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                let text = printable(s(&i["raw"]));
                ui.add(
                    egui::TextEdit::multiline(&mut text.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .interactive(true)
                        .code_editor(),
                );
            });
        if close {
            self.collab.selected = None;
        }
        if let Some(f) = open_flow {
            self.open_in_history(f);
        }
    }
}

/// The configure request the provider form describes: only the chosen
/// provider's settings.
fn configure_request(c: &CollabUi) -> pb::ConfigureOastRequest {
    let interactsh = c.provider == "interactsh";
    let hosted = c.provider == "self-hosted";
    let field = |s: &str| {
        if hosted {
            s.trim().to_string()
        } else {
            String::new()
        }
    };
    let dns = hosted && !c.dns_domain.trim().is_empty();
    pb::ConfigureOastRequest {
        provider: c.provider.clone(),
        servers: if interactsh {
            c.servers
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        } else {
            Vec::new()
        },
        token: None,
        public_url: field(&c.public_url),
        listen: field(&c.listen),
        wildcard: hosted && c.wildcard && !dns,
        allow_remote: hosted && c.allow_remote,
        dns_domain: if dns {
            c.dns_domain.trim().into()
        } else {
            String::new()
        },
        dns_listen: if dns {
            c.dns_listen.trim().into()
        } else {
            String::new()
        },
        dns_answer: if dns {
            c.dns_answer
                .split([',', ' '])
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .map(String::from)
                .collect()
        } else {
            Vec::new()
        },
    }
}

/// The DNS listener's state in three lines: where, counts, last query.
fn dns_lines(d: &pb::OastDnsStatus) -> [String; 3] {
    [
        format!(
            "DNS zone {} on {} (udp, tcp), answers {}",
            d.zone,
            d.udp,
            d.answers.join(", ")
        ),
        format!(
            "{} queries: {} callbacks, {} other names, {} refused, {} rate-limited, {} malformed",
            d.queries, d.matched, d.unmatched, d.refused, d.rate_limited, d.malformed
        ),
        match d.last_query_ms {
            Some(ms) => format!("last query {}", clock(ms)),
            None => format!(
                "no query yet: check that {} has an NS record pointing here (with glue)",
                d.zone
            ),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(delay(1500), "1.5 s");
        assert_eq!(delay(-1), "-");
        assert_eq!(printable("a\u{1b}[31mb\r\n"), "a·[31mb\n");
        let v = serde_json::json!({ "label": "x", "job_id": 3, "rule_id": "active/ssrf", "param": "query:u" });
        assert_eq!(belongs(&v), "x · job #3 · active/ssrf · query:u");
        assert_eq!(clock(0), "-");
    }

    #[test]
    fn the_form_sends_only_the_chosen_providers_settings() {
        let mut c = CollabUi {
            provider: "self-hosted".into(),
            public_url: " http://oast.example.com ".into(),
            listen: "203.0.113.7:8081".into(),
            wildcard: true,
            allow_remote: true,
            dns_domain: "oast.example.com".into(),
            dns_listen: "203.0.113.7:53".into(),
            dns_answer: "203.0.113.7, 2001:db8::7".into(),
            servers: "oast.fun".into(),
            ..CollabUi::default()
        };
        let r = configure_request(&c);
        assert_eq!(r.public_url, "http://oast.example.com");
        assert!(r.allow_remote && r.servers.is_empty());
        assert!(!r.wildcard, "a DNS zone implies it");
        assert_eq!(r.dns_domain, "oast.example.com");
        assert_eq!(r.dns_listen, "203.0.113.7:53");
        assert_eq!(r.dns_answer, ["203.0.113.7", "2001:db8::7"]);

        // Without a zone, the DNS fields are not sent.
        c.dns_domain = " ".into();
        let r = configure_request(&c);
        assert!(r.wildcard && r.dns_listen.is_empty() && r.dns_answer.is_empty());

        // Interactsh: none of the self-hosted settings.
        c.provider = "interactsh".into();
        c.dns_domain = "oast.example.com".into();
        let r = configure_request(&c);
        assert_eq!(r.servers, ["oast.fun"]);
        assert!(r.public_url.is_empty() && r.dns_domain.is_empty() && !r.allow_remote);
    }

    #[test]
    fn dns_status_reads_in_three_lines() {
        let mut d = pb::OastDnsStatus {
            zone: "oast.example.com".into(),
            udp: "203.0.113.7:53".into(),
            tcp: "203.0.113.7:53".into(),
            answers: vec!["203.0.113.7".into()],
            queries: 5,
            matched: 2,
            unmatched: 3,
            ..Default::default()
        };
        let l = dns_lines(&d);
        assert!(l[0].contains("oast.example.com on 203.0.113.7:53"));
        assert!(l[1].starts_with("5 queries: 2 callbacks, 3 other names"));
        assert!(l[2].contains("NS record"));
        d.last_query_ms = Some(1_797_300_000_000);
        assert!(dns_lines(&d)[2].starts_with("last query "));
    }
}
