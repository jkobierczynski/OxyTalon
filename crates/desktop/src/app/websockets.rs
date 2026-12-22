//! The WebSockets view: connections the proxy captured (left) and the
//! messages of the selected one (centre), with a direction filter, text
//! search and a payload pane (text, pretty JSON or hex). While the view is
//! open it polls once a second: the connection list, and the selected
//! connection's messages after the last one it has, so a live connection
//! scrolls in as it runs.
//!
//! **Send…** (or **Resend…** on a message the client sent) opens a composer
//! that replays the connection's handshake on a new connection and sends a
//! message on it, optionally after the client's earlier messages; the new
//! connection is then selected.

use std::time::{Duration, Instant};

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::{AMBER, App, BLUE, GREEN, RED, View, sessions};
use crate::client::{ApiError, Reply};

/// Messages kept per connection in the view; older ones are dropped.
const KEEP: usize = 20_000;
/// Payload bytes shown in the detail pane.
const SHOW_MAX: usize = 256 * 1024;
const POLL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Dir {
    #[default]
    All,
    ToServer,
    ToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Format {
    #[default]
    Text,
    Json,
    Hex,
}

#[derive(Default)]
pub struct WsUi {
    conns: Vec<pb::WsConnection>,
    selected: Option<i64>,
    messages: Vec<pb::WsMessage>,
    /// Messages dropped from the front to stay under [`KEEP`].
    dropped: usize,
    selected_msg: Option<i64>,
    /// Scroll to the selected message once it is loaded.
    reveal: bool,
    dir: Dir,
    search: String,
    format: Format,
    follow: bool,
    /// Show an edited message's payload as first sent.
    original: bool,
    last_poll: Option<Instant>,
    compose: Option<Compose>,
}

/// A message to send on a new connection.
struct Compose {
    /// The handshake flow to replay.
    flow_id: i64,
    text: String,
    binary: bool,
    /// The client's data messages before the one being resent.
    prelude: Vec<pb::WsMessage>,
    use_prelude: bool,
    settle_ms: u32,
    profile: String,
    sending: bool,
    /// What the last send did.
    result: Option<(String, Color32)>,
}

impl Compose {
    fn new(flow_id: i64) -> Self {
        Self {
            flow_id,
            text: String::new(),
            binary: false,
            prelude: Vec::new(),
            use_prelude: false,
            settle_ms: 1000,
            profile: String::new(),
            sending: false,
            result: None,
        }
    }
}

impl WsUi {
    fn last_seq(&self) -> Option<i64> {
        self.messages.last().map(|m| m.seq)
    }

    fn select(&mut self, flow_id: i64) {
        if self.selected != Some(flow_id) {
            self.selected = Some(flow_id);
            self.messages.clear();
            self.dropped = 0;
            self.selected_msg = None;
            self.follow = true;
            self.last_poll = None;
        }
    }

    /// Show message `seq` of a connection (from another view).
    pub(super) fn open(&mut self, flow_id: i64, seq: i64) {
        self.select(flow_id);
        self.dir = Dir::All;
        self.search.clear();
        self.follow = false;
        self.selected_msg = Some(seq);
        self.reveal = true;
    }

    fn shown(&self, m: &pb::WsMessage) -> bool {
        let dir_ok = match self.dir {
            Dir::All => true,
            Dir::ToServer => m.direction == "to_server",
            Dir::ToClient => m.direction == "to_client",
        };
        dir_ok
            && (self.search.is_empty()
                || m.payload
                    .windows(self.search.len())
                    .any(|w| w == self.search.as_bytes()))
    }
}

/// The payload on one line, clipped, for the message list.
fn preview(m: &pb::WsMessage) -> String {
    if m.opcode == "close" && m.payload.len() >= 2 {
        let code = u16::from_be_bytes([m.payload[0], m.payload[1]]);
        return format!("code {code} {}", String::from_utf8_lossy(&m.payload[2..]));
    }
    let head = &m.payload[..m.payload.len().min(400)];
    match std::str::from_utf8(head) {
        Ok(s) if m.opcode != "binary" => s
            .chars()
            .map(|c| if c.is_control() { '·' } else { c })
            .take(160)
            .collect(),
        _ => head
            .iter()
            .take(48)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

fn hexdump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, row) in bytes.chunks(16).enumerate() {
        let hex: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = row
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!("{:08x}  {:<47}  {ascii}\n", i * 16, hex.join(" ")));
    }
    out
}

fn payload_text(m: &pb::WsMessage, format: Format) -> String {
    let bytes = &m.payload[..m.payload.len().min(SHOW_MAX)];
    match format {
        Format::Hex => hexdump(bytes),
        Format::Json => match serde_json::from_slice::<serde_json::Value>(bytes) {
            Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_default(),
            Err(_) => String::from_utf8_lossy(bytes).into_owned(),
        },
        Format::Text => String::from_utf8_lossy(bytes).into_owned(),
    }
}

impl App {
    pub(super) fn ws_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::WebSockets || !self.backend.is_connected() {
            return;
        }
        match self.ws.last_poll.map(|t| t.elapsed()) {
            Some(e) if e < POLL => ctx.request_repaint_after(POLL - e),
            _ => {
                self.ws.last_poll = Some(Instant::now());
                self.backend.list_ws_connections();
                if let Some(id) = self.ws.selected
                    && self.ws.follow
                {
                    self.backend.list_ws_messages(id, self.ws.last_seq());
                }
                ctx.request_repaint_after(POLL);
            }
        }
    }

    pub(super) fn ws_reply(&mut self, r: Reply) {
        match r {
            Reply::WsConnections(list) => {
                self.ws.conns = list;
                if self.ws.selected.is_none()
                    && let Some(first) = self.ws.conns.first()
                {
                    let id = first.flow_id;
                    self.ws.select(id);
                }
            }
            Reply::WsMessages(flow_id, list) => {
                if self.ws.selected != Some(flow_id) {
                    return;
                }
                // Replies can overlap: keep only messages after the last one.
                let last = self.ws.last_seq();
                self.ws
                    .messages
                    .extend(list.into_iter().filter(|m| last.is_none_or(|l| m.seq > l)));
                if self.ws.messages.len() > KEEP {
                    let n = self.ws.messages.len() - KEEP;
                    self.ws.messages.drain(..n);
                    self.ws.dropped += n;
                }
            }
            Reply::WsReplayed(r) => {
                if let Some(c) = self.ws.compose.as_mut() {
                    c.sending = false;
                    let status = r.status.map_or("no answer".into(), |s| s.to_string());
                    let mut text = format!(
                        "connection #{}: handshake {status}, {} message(s)",
                        r.flow_id,
                        r.messages.len()
                    );
                    if let Some(e) = &r.error {
                        text.push_str(&format!(" — {e}"));
                    }
                    let color = if r.error.is_some() { AMBER } else { GREEN };
                    c.result = Some((text, color));
                    // Further sends replay the same handshake.
                }
                self.ws.select(r.flow_id);
                self.ws.last_poll = None;
                self.backend.list_ws_connections();
            }
            _ => {}
        }
    }

    pub(super) fn ws_error(&mut self, op: &str, err: &ApiError) {
        if op == "ReplayWebSocket"
            && let Some(c) = self.ws.compose.as_mut()
        {
            c.sending = false;
            c.result = Some((format!("not sent: {}", err.message), RED));
        }
    }

    /// Open the composer for the selected connection; with `from`, resend
    /// that client message.
    fn compose(&mut self, from: Option<&pb::WsMessage>) {
        let Some(flow_id) = self.ws.selected else {
            return;
        };
        let mut c = Compose::new(flow_id);
        if let Some(m) = from {
            c.text = String::from_utf8_lossy(&m.payload).into_owned();
            c.binary = m.opcode == "binary";
            c.prelude = self
                .ws
                .messages
                .iter()
                .filter(|p| {
                    p.seq < m.seq
                        && p.direction == "to_server"
                        && (p.opcode == "text" || p.opcode == "binary")
                })
                .cloned()
                .collect();
            c.use_prelude = !c.prelude.is_empty();
        }
        if let Some(old) = &self.ws.compose {
            c.settle_ms = old.settle_ms;
            c.profile = old.profile.clone();
        }
        self.backend.list_sessions();
        self.ws.compose = Some(c);
    }

    fn ws_compose(&mut self, ui: &mut egui::Ui) {
        let names = self.profiles.names();
        let Some(c) = self.ws.compose.as_mut() else {
            return;
        };
        let mut close = false;
        let mut send = None;
        ui.horizontal(|ui| {
            ui.heading("Send on a new connection");
            if ui.small_button("✕").on_hover_text("Close").clicked() {
                close = true;
            }
        });
        ui.label(
            RichText::new(format!(
                "Replays handshake flow #{} to open a new connection, sends the message, waits for replies, then closes.",
                c.flow_id
            ))
            .small()
            .color(Color32::GRAY),
        );
        ui.horizontal(|ui| {
            ui.selectable_value(&mut c.binary, false, "Text");
            ui.selectable_value(&mut c.binary, true, "Binary");
        });
        egui::ScrollArea::vertical()
            .max_height(crate::panes::z(220.0))
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut c.text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(8)
                        .hint_text("message payload"),
                );
            });
        if !c.prelude.is_empty() {
            ui.checkbox(
                &mut c.use_prelude,
                format!("first send the client's {} earlier message(s)", c.prelude.len()),
            )
            .on_hover_text("Replay what the client sent before this message (login, subscribe…), in order, so the server is in the same state.");
        }
        ui.horizontal(|ui| {
            ui.label("wait for replies");
            ui.add(
                egui::DragValue::new(&mut c.settle_ms)
                    .range(50..=30_000)
                    .suffix(" ms"),
            )
            .on_hover_text("After each message, wait until the server has been quiet this long");
        });
        ui.horizontal(|ui| {
            ui.label("session");
            sessions::picker(ui, "ws-session-profile", &mut c.profile, &names);
        });
        ui.horizontal(|ui| {
            let label = if c.sending { "Sending…" } else { "Send" };
            if ui
                .add_enabled(!c.sending, egui::Button::new(RichText::new(label).strong()))
                .clicked()
            {
                let opcode = if c.binary { "binary" } else { "text" };
                let mut messages: Vec<pb::WsStep> = if c.use_prelude {
                    c.prelude
                        .iter()
                        .map(|m| pb::WsStep {
                            opcode: m.opcode.clone(),
                            payload: m.payload.clone(),
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                messages.push(pb::WsStep {
                    opcode: opcode.into(),
                    payload: c.text.clone().into_bytes(),
                });
                c.sending = true;
                c.result = None;
                send = Some(pb::ReplayWebSocketRequest {
                    flow_id: c.flow_id,
                    handshake: None,
                    messages,
                    session_profile: Some(c.profile.clone()).filter(|p| !p.is_empty()),
                    settle_ms: c.settle_ms,
                    timeout_ms: 0,
                });
            }
        });
        if let Some((text, color)) = &c.result {
            ui.label(RichText::new(text).color(*color));
        }
        if close {
            self.ws.compose = None;
        }
        if let Some(req) = send {
            self.backend.replay_web_socket(req);
        }
    }

    pub(super) fn websockets_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("ws-connections")
            .resizable(true)
            .default_size(320.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.ws_connections(ui);
            });
        if self.ws.selected.is_none() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    "No WebSocket connection selected. Connections appear here when a request \
                     through the proxy is upgraded to a WebSocket.",
                );
            });
            return;
        }
        if self.ws.compose.is_some() {
            crate::panes::Pane::right("ws-compose")
                .resizable(true)
                .default_size(380.0)
                .show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    self.ws_compose(ui);
                });
        }
        crate::panes::Pane::bottom("ws-detail")
            .resizable(true)
            .default_size(260.0)
            .show(ui, |ui| {
                ui.set_min_height(crate::panes::z(220.0));
                self.ws_detail(ui);
            });
        crate::panes::rest(ui, "ws-detail", true, |ui| self.ws_messages(ui));
    }

    fn ws_connections(&mut self, ui: &mut egui::Ui) {
        ui.heading("Connections");
        if self.ws.conns.is_empty() {
            ui.label(RichText::new("none captured yet").color(Color32::GRAY));
            return;
        }
        let keys = crate::nav::ListNav::begin(
            ui,
            self.ws.conns.iter().map(|c| c.flow_id),
            self.ws.selected,
        );
        let mut pick = keys.pick;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for c in &self.ws.conns {
                let scheme = if c.scheme == "https" { "wss" } else { "ws" };
                let by = if c.origin == "proxy" {
                    String::new()
                } else {
                    format!("  ↻ {}", c.origin)
                };
                let text = format!(
                    "#{}  {scheme}://{}:{}{}\n{} messages  → {}  ← {}{by}",
                    c.flow_id, c.host, c.port, c.path, c.messages, c.to_server, c.to_client
                );
                let selected = self.ws.selected == Some(c.flow_id);
                let r = ui.selectable_label(selected, RichText::new(text).monospace());
                keys.row(c.flow_id, &r);
                if r.clicked() {
                    pick = Some(c.flow_id);
                }
            }
        });
        if let Some(id) = pick {
            self.ws.select(id);
        }
    }

    fn ws_messages(&mut self, ui: &mut egui::Ui) {
        let Some(flow_id) = self.ws.selected else {
            return;
        };
        let mut open = false;
        let mut compose = false;
        let mut fuzz_ws = false;
        ui.horizontal(|ui| {
            if let Some(c) = self.ws.conns.iter().find(|c| c.flow_id == flow_id) {
                let scheme = if c.scheme == "https" { "wss" } else { "ws" };
                ui.label(
                    RichText::new(format!("{scheme}://{}:{}{}", c.host, c.port, c.path))
                        .strong()
                        .monospace(),
                );
            }
            if ui
                .link(format!("handshake flow #{flow_id}"))
                .on_hover_text("Open in History")
                .clicked()
            {
                open = true;
            }
        });
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.ws.dir, Dir::All, "Both ways");
            ui.selectable_value(&mut self.ws.dir, Dir::ToServer, "→ to server");
            ui.selectable_value(&mut self.ws.dir, Dir::ToClient, "← to client");
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.ws.search)
                    .hint_text("payload contains…")
                    .desired_width(crate::panes::z(220.0)),
            );
            ui.separator();
            ui.checkbox(&mut self.ws.follow, "Live")
                .on_hover_text("Fetch new messages once a second");
            ui.separator();
            if ui
                .button("Send…")
                .on_hover_text("Open a new connection with this handshake and send a message")
                .clicked()
            {
                compose = true;
            }
            if ui
                .button("Fuzz…")
                .on_hover_text("Fuzz this connection's last client message, each payload on a new connection (Intruder view)")
                .clicked()
            {
                fuzz_ws = true;
            }
        });
        let shown: Vec<usize> = (0..self.ws.messages.len())
            .filter(|&i| self.ws.shown(&self.ws.messages[i]))
            .collect();
        let mut note = format!("{} of {} messages", shown.len(), self.ws.messages.len());
        if self.ws.dropped > 0 {
            note.push_str(&format!(
                " ({} older not kept in this view)",
                self.ws.dropped
            ));
        }
        ui.label(RichText::new(note).small().color(Color32::GRAY));
        ui.separator();
        let t0 = self.ws.messages.first().map_or(0, |m| m.at_ms);
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + 4.0;
        let keys = crate::nav::ListNav::begin(
            ui,
            shown.iter().map(|&i| self.ws.messages[i].seq),
            self.ws.selected_msg,
        );
        let mut pick = keys.pick;
        let rows_keep = crate::panes::rows(ui, "messages", row_h);
        let mut area = rows_keep.area(
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(self.ws.follow),
        );
        let wanted = self
            .ws
            .reveal
            .then(|| {
                shown
                    .iter()
                    .position(|&i| Some(self.ws.messages[i].seq) == self.ws.selected_msg)
            })
            .flatten();
        self.ws.reveal &= wanted.is_none();
        if let Some(y) = keys.index.or(wanted).and_then(|i| {
            let total = row_h + ui.spacing().item_spacing.y;
            crate::nav::reveal(rows_keep.offset, ui.available_height(), i, total)
        }) {
            area = area.vertical_scroll_offset(y);
        }
        let rows_out = area.show_rows(ui, row_h, shown.len(), |ui, range| {
            // One line per row: show_rows needs a fixed row height.
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
            for &i in &shown[range] {
                let m = &self.ws.messages[i];
                let (arrow, color) = if m.direction == "to_server" {
                    ("→", BLUE)
                } else {
                    ("←", GREEN)
                };
                let mut kind = if m.compressed {
                    format!("{}+z", m.opcode)
                } else {
                    m.opcode.clone()
                };
                if m.hook.is_some() {
                    // Decided by intercept: edited (✎) or let through (·).
                    kind.push(if m.original.is_some() { '✎' } else { '·' });
                }
                let line = format!(
                    "{:>6}  {:>9.3}s  {arrow} {kind:<9} {:>8}  {}",
                    m.seq,
                    (m.at_ms - t0) as f64 / 1000.0,
                    m.length,
                    preview(m)
                );
                let mut text = RichText::new(line).monospace().color(color);
                if m.decode_error.is_some() {
                    text = text.color(RED);
                }
                let selected = self.ws.selected_msg == Some(m.seq);
                if super::fixed_row(ui, row_h, |ui| ui.selectable_label(selected, text)).clicked() {
                    pick = Some(m.seq);
                }
            }
        });
        rows_keep.shown(ui, rows_out.state.clamped_offset().y);
        if let Some(seq) = pick {
            self.ws.selected_msg = Some(seq);
        }
        if compose {
            self.compose(None);
        }
        if fuzz_ws {
            self.fuzz_ws_connection(flow_id);
        }
        if open {
            self.open_in_history(flow_id);
        }
    }

    fn ws_detail(&mut self, ui: &mut egui::Ui) {
        let Some(seq) = self.ws.selected_msg else {
            ui.label(RichText::new("Select a message to see its payload.").color(Color32::GRAY));
            return;
        };
        let Some(m) = self.ws.messages.iter().find(|m| m.seq == seq).cloned() else {
            return;
        };
        let mut resend = false;
        ui.horizontal(|ui| {
            let dir = if m.direction == "to_server" {
                "→ to server"
            } else {
                "← to client"
            };
            ui.strong(format!(
                "#{}  {dir}  {}  {} bytes",
                m.seq, m.opcode, m.length
            ));
            if m.compressed {
                ui.label(RichText::new("permessage-deflate").color(AMBER));
            }
            if m.truncated {
                ui.label(
                    RichText::new(format!("first {} bytes kept", m.payload.len())).color(AMBER),
                );
            }
            if let Some(e) = &m.decode_error {
                ui.label(RichText::new(format!("not decoded: {e}")).color(RED));
            }
            if let Some(h) = &m.hook {
                ui.label(RichText::new(h).color(AMBER));
            }
            if m.original.is_some() {
                ui.toggle_value(&mut self.ws.original, "Original")
                    .on_hover_text("Show the payload as first sent, before the intercept edit");
            }
            ui.separator();
            ui.selectable_value(&mut self.ws.format, Format::Text, "Text");
            ui.selectable_value(&mut self.ws.format, Format::Json, "JSON");
            ui.selectable_value(&mut self.ws.format, Format::Hex, "Hex");
            if ui.button("Copy").clicked() {
                ui.ctx()
                    .copy_text(String::from_utf8_lossy(&m.payload).into_owned());
            }
            if m.direction == "to_server"
                && (m.opcode == "text" || m.opcode == "binary")
                && ui
                    .button("Resend…")
                    .on_hover_text("Edit this message and send it on a new connection")
                    .clicked()
            {
                resend = true;
            }
        });
        if resend {
            self.compose(Some(&m));
        }
        let mut m = m;
        if self.ws.original
            && let Some(o) = m.original.take()
        {
            m.payload = o;
        }
        let mut text = payload_text(&m, self.ws.format);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(14)
                        .interactive(true),
                );
            });
    }
}
