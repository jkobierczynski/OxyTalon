//! gRPC in the desktop (module `api`): the **gRPC** tab of a flow's detail
//! (History, the Site map and the Fuzzer), which shows a gRPC or gRPC-Web
//! message's frames decoded (as JSON with a stored schema, as numbered
//! fields without one) with the call's status, and **Edit as JSON** in
//! Replay and Intercept, which reads the body into one JSON text per
//! message and, on Apply, encodes them back through the `<@grpc(type)>`
//! transform tag and puts the new body in the editor (`Content-Length`
//! following, when the message has one). The daemon decodes and encodes
//! (`GrpcDecode`, `ExpandTransform`); this file only asks and shows.

use std::sync::mpsc::{Receiver, TryRecvError};

use eframe::egui::{self, RichText};
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{AMBER, GREEN, RED};
use crate::client::{Backend, GrpcCall};

/// Most messages of one body drawn.
const MESSAGES_SHOWN: usize = 50;

/// Where a message's head ends: (end of the head, length of the blank
/// line after it).
pub(crate) fn split(msg: &[u8]) -> Option<(usize, usize)> {
    if let Some(i) = msg.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((i, 4));
    }
    msg.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2))
}

/// A header's value in an HTTP/1.x head or a rendered HTTP/2 head
/// (pseudo-headers such as `:path` included), names matched in any case.
pub(crate) fn header_value<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(head).ok()?;
    text.lines().find_map(|l| {
        let (n, v) = match l.strip_prefix(':') {
            Some(rest) => {
                let (n, v) = rest.split_once(':')?;
                (&l[..n.len() + 1], v)
            }
            None => l.split_once(':')?,
        };
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Whether a `Content-Type` is gRPC or gRPC-Web.
pub(crate) fn is_grpc_type(content_type: &str) -> bool {
    content_type
        .trim()
        .to_ascii_lowercase()
        .starts_with("application/grpc")
}

/// Whether a head says its body is gRPC or gRPC-Web.
pub(crate) fn is_grpc(head: &[u8]) -> bool {
    header_value(head, "content-type").is_some_and(is_grpc_type)
}

/// The path a request calls (`/pkg.Service/Method`): `:path`, else the
/// start line's target, without a scheme and host or a query.
pub(crate) fn call_path(head: &[u8]) -> Option<String> {
    let target = match header_value(head, ":path") {
        Some(p) => p.to_string(),
        None => {
            let first = std::str::from_utf8(head).ok()?.lines().next()?;
            first.split_whitespace().nth(1)?.to_string()
        }
    };
    let target = match target.split_once("://") {
        Some((_, rest)) => rest.find('/').map(|i| rest[i..].to_string())?,
        None => target,
    };
    let path = target.split('?').next().unwrap_or("").to_string();
    path.starts_with('/').then_some(path)
}

/// `head` with every `Content-Length` header set to `len` (a head without
/// one is returned as it is).
pub(crate) fn set_content_length(head: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 4);
    let mut rest = head;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let line = &rest[..end];
        let body = line
            .strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .unwrap_or(line);
        let eol = &line[body.len()..];
        match body.iter().position(|&b| b == b':') {
            Some(i)
                if body[..i]
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"content-length") =>
            {
                out.extend_from_slice(&body[..=i]);
                out.extend_from_slice(format!(" {len}").as_bytes());
                out.extend_from_slice(eol);
            }
            _ => out.extend_from_slice(line),
        }
        rest = &rest[end..];
    }
    out
}

/// The messages as transform tags: each `<@grpc(type)><@raw>json</@raw></@grpc>`,
/// all in `<@base64>` for gRPC-Web text. Each text must be JSON.
pub(crate) fn tagged_body(msgs: &[(String, String)], web_text: bool) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (i, (ty, text)) in msgs.iter().enumerate() {
        let ty = ty.trim().trim_start_matches('.');
        if ty.is_empty() {
            return Err(format!("message {i}: no message type"));
        }
        serde_json::from_str::<Value>(text).map_err(|e| format!("message {i}: {e}"))?;
        if text.contains("</@raw>") {
            return Err(format!("message {i}: the text contains </@raw>"));
        }
        let raw = oxytalon_transform::wrap("raw", &[], text.as_bytes());
        out.extend_from_slice(&oxytalon_transform::wrap("grpc", &[ty], &raw));
    }
    Ok(if web_text {
        oxytalon_transform::wrap("base64", &[], &out)
    } else {
        out
    })
}

/// `msg` with its body replaced by `body` (and `Content-Length` set when
/// the head has one).
pub(crate) fn with_body(msg: &[u8], body: &[u8]) -> Vec<u8> {
    let Some((end, sep)) = split(msg) else {
        return body.to_vec();
    };
    let mut out = set_content_length(&msg[..end], body.len());
    out.extend_from_slice(&msg[end..end + sep]);
    out.extend_from_slice(body);
    out
}

/// `GrpcDecode`'s request for a body in an editor (`None`: not gRPC).
pub(crate) fn decode_request(msg: &[u8], request: bool, path: Option<&str>) -> Option<Value> {
    let (end, sep) = split(msg)?;
    let head = &msg[..end];
    let ct = header_value(head, "content-type").filter(|c| is_grpc_type(c))?;
    let body = &msg[end + sep..];
    let b64 = String::from_utf8(oxytalon_codec::text::base64_encode(body, false)).ok()?;
    let path = path.map(str::to_string).or_else(|| call_path(head));
    Some(json!({
        "body": b64,
        "content_type": ct,
        "path": path,
        "request": request,
        "encoding": header_value(head, "grpc-encoding"),
    }))
}

/// One line about a decoded body: wire, method, type, schema.
fn summary(d: &Value, api: &Value) -> String {
    let mut parts = vec![format!(
        "{}{}",
        d["wire"].as_str().unwrap_or("grpc"),
        d["codec"]
            .as_str()
            .filter(|c| !c.is_empty() && *c != "proto")
            .map(|c| format!("+{c}"))
            .unwrap_or_default()
    )];
    if let Some(p) = d["method"]["path"].as_str() {
        parts.push(p.to_string());
    }
    if let Some(t) = d["type_name"].as_str() {
        parts.push(format!("type {t}"));
    }
    parts.push(match api.as_i64() {
        Some(id) => format!("schema of API #{id}"),
        None => "no schema: fields by number".to_string(),
    });
    parts.join(" · ")
}

/// The call's status as one line, and whether it is OK.
fn status_line(s: &Value) -> Option<(String, bool)> {
    let code = s["code"].as_u64()?;
    let mut line = format!("status {code} {}", s["name"].as_str().unwrap_or(""));
    if let Some(m) = s["message"].as_str() {
        line.push_str(&format!(": {m}"));
    }
    if s["details"].as_bool() == Some(true) {
        line.push_str(" (rich error details sent)");
    }
    Some((line, code == 0))
}

/// A message's text: the JSON indented, else the raw fields' text.
fn message_text(m: &Value) -> Option<String> {
    if let Some(j) = m.get("json").filter(|j| !j.is_null()) {
        return serde_json::to_string_pretty(j).ok();
    }
    m["raw_text"].as_str().map(str::to_string)
}

/// Read-only, selectable code text.
fn code(ui: &mut egui::Ui, text: &str) {
    let mut t = text;
    ui.add(
        egui::TextEdit::multiline(&mut t)
            .code_editor()
            .desired_rows(1)
            .desired_width(f32::INFINITY),
    );
}

/// One decoded body: summary, status, messages, trailers, notes.
fn decoded_ui(ui: &mut egui::Ui, d: &Value, api: &Value, salt: (i64, bool)) {
    if d.is_null() {
        ui.label(RichText::new("No message.").weak());
        return;
    }
    if let Some(e) = d["error"].as_str() {
        ui.label(RichText::new(e).color(AMBER));
        return;
    }
    ui.label(RichText::new(summary(d, api)).weak());
    if api.is_null() {
        ui.label(
            RichText::new(
                "Add the service's .proto files (oxytalon grpc schema add) or fetch them by \
                 reflection (API view) to see field names.",
            )
            .weak(),
        );
    }
    if let Some((line, ok)) = status_line(&d["status"]) {
        ui.label(
            RichText::new(line)
                .color(if ok { GREEN } else { RED })
                .strong(),
        );
    }
    if d["truncated"].as_bool() == Some(true) {
        ui.label(RichText::new("⚠ the body was cut when it was captured").color(AMBER));
    }
    let msgs = d["messages"].as_array().cloned().unwrap_or_default();
    if msgs.is_empty() {
        ui.label(RichText::new("No messages in the body.").weak());
    }
    for m in msgs.iter().take(MESSAGES_SHOWN) {
        let mut title = format!(
            "Message {} · {} bytes",
            m["index"].as_u64().unwrap_or(0),
            m["size"].as_u64().unwrap_or(0)
        );
        if m["compressed"].as_bool() == Some(true) {
            title.push_str(&format!(
                ", compressed ({} decompressed)",
                m["decoded_size"].as_u64().unwrap_or(0)
            ));
        }
        egui::CollapsingHeader::new(title)
            .id_salt(("grpc-msg", salt, m["index"].as_u64()))
            .default_open(true)
            .show(ui, |ui| {
                if let Some(e) = m["error"].as_str() {
                    ui.label(RichText::new(e).color(AMBER));
                }
                if let Some(text) = message_text(m) {
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(text.clone());
                    }
                    code(ui, &text);
                }
            });
    }
    if msgs.len() > MESSAGES_SHOWN {
        ui.label(RichText::new(format!("… {} more", msgs.len() - MESSAGES_SHOWN)).weak());
    }
    if let Some(t) = d["trailers"].as_array().filter(|t| !t.is_empty()) {
        ui.label(RichText::new("gRPC-Web trailers").strong());
        for p in t {
            ui.label(
                RichText::new(format!(
                    "{}: {}",
                    p[0].as_str().unwrap_or(""),
                    p[1].as_str().unwrap_or("")
                ))
                .monospace(),
            );
        }
    }
    if let Some(n) = d["leftover"].as_u64().filter(|n| *n > 0) {
        ui.label(RichText::new(format!("{n} byte(s) after the last whole frame")).color(AMBER));
    }
    for n in d["notes"].as_array().into_iter().flatten() {
        ui.label(RichText::new(n.as_str().unwrap_or("")).weak());
    }
}

/// The gRPC tab of one side of a flow's detail.
#[derive(Default)]
pub(super) struct GrpcPanel {
    /// The flow and side shown (or asked for).
    key: Option<(i64, bool)>,
    raw: bool,
    defaults: bool,
    pending: Option<Receiver<Result<Value, String>>>,
    result: Option<Result<Value, String>>,
}

impl GrpcPanel {
    /// Decode (once per flow, side and switches) and draw.
    pub fn show(&mut self, ui: &mut egui::Ui, backend: &Backend, flow: i64, response: bool) {
        let key = (flow, response);
        let mut reload = self.key != Some(key);
        ui.horizontal(|ui| {
            reload |= ui
                .checkbox(&mut self.raw, "Raw fields")
                .on_hover_text("Read without a schema: field numbers and wire types")
                .changed();
            reload |= ui
                .checkbox(&mut self.defaults, "Default values")
                .on_hover_text("Show every field of the schema, unset ones with their default")
                .changed();
            reload |= ui.button("Reload").clicked();
        });
        if reload {
            self.key = Some(key);
            self.result = None;
            self.pending = Some(backend.grpc_json(
                GrpcCall::Decode,
                json!({
                    "flow": flow,
                    "side": if response { "response" } else { "request" },
                    "raw": self.raw,
                    "emit_defaults": self.defaults,
                }),
            ));
        }
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(r) => {
                    self.result = Some(r);
                    self.pending = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.result = Some(Err("the call ended without an answer".into()));
                    self.pending = None;
                }
            }
        }
        if self.pending.is_some() {
            ui.label(RichText::new("Decoding…").weak());
            return;
        }
        match &self.result {
            Some(Ok(v)) => {
                let side = &v[if response { "response" } else { "request" }];
                egui::ScrollArea::vertical()
                    .id_salt(("grpc-panel", response))
                    .auto_shrink([false, false])
                    .show(ui, |ui| decoded_ui(ui, side, &v["api"], key));
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(RED));
            }
            None => {}
        }
    }
}

/// One message in the JSON editor.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EditMsg {
    pub type_name: String,
    pub text: String,
}

/// What the editor read: its messages, or why it cannot edit the body.
pub(crate) fn edit_messages(v: &Value) -> Result<(Vec<EditMsg>, String), String> {
    if let Some(e) = v["error"].as_str() {
        return Err(e.to_string());
    }
    let ty = v["type_name"].as_str().map(str::to_string).ok_or_else(|| {
        "no schema knows this call's message type: add the service's .proto files \
         (oxytalon grpc schema add) or fetch them by reflection (API view)"
            .to_string()
    })?;
    let mut msgs = Vec::new();
    for m in v["messages"].as_array().into_iter().flatten() {
        let j = m.get("json").filter(|j| !j.is_null()).ok_or_else(|| {
            format!(
                "message {} does not fit {ty}{}",
                m["index"],
                m["error"]
                    .as_str()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default()
            )
        })?;
        msgs.push(EditMsg {
            type_name: ty.clone(),
            text: serde_json::to_string_pretty(j).unwrap_or_default(),
        });
    }
    let mut info = format!("{} message(s) of {ty}", msgs.len());
    if let Some(p) = v["method"]["path"].as_str() {
        info = format!("{p} · {info}");
    }
    if v["messages"]
        .as_array()
        .is_some_and(|a| a.iter().any(|m| m["compressed"].as_bool() == Some(true)))
    {
        info.push_str(" · compressed messages go back uncompressed (flag 0)");
    }
    if v["trailers"].as_array().is_some_and(|t| !t.is_empty()) {
        info.push_str(" · Apply drops the gRPC-Web trailer frame");
    }
    Ok((msgs, info))
}

/// **Edit as JSON** for Replay and Intercept.
#[derive(Default)]
pub(super) struct GrpcEdit {
    pub open: bool,
    decoding: Option<Receiver<Result<Value, String>>>,
    encoding: Option<Receiver<Result<pb::ExpandTransformReply, String>>>,
    msgs: Vec<EditMsg>,
    web_text: bool,
    info: String,
    error: Option<String>,
}

impl GrpcEdit {
    /// Read `msg`'s body (a request, or a response with `request` false;
    /// `path` names the call when the head does not).
    pub fn read(&mut self, backend: &Backend, msg: &[u8], request: bool, path: Option<&str>) {
        self.open = true;
        self.error = None;
        self.msgs.clear();
        self.info.clear();
        match decode_request(msg, request, path) {
            Some(req) => {
                self.web_text = req["content_type"]
                    .as_str()
                    .is_some_and(|c| c.to_ascii_lowercase().contains("grpc-web-text"));
                self.decoding = Some(backend.grpc_json(GrpcCall::Decode, req));
            }
            None => self.error = Some("the message is not gRPC".into()),
        }
    }

    /// The **Edit as JSON** toggle, shown for gRPC messages only.
    pub fn button(
        &mut self,
        ui: &mut egui::Ui,
        backend: &Backend,
        msg: &[u8],
        request: bool,
        path: Option<&str>,
    ) {
        let grpc = split(msg).is_some_and(|(end, _)| is_grpc(&msg[..end]));
        if !grpc && !self.open {
            return;
        }
        let label = if self.open {
            "Close JSON"
        } else {
            "Edit as JSON"
        };
        if ui
            .add_enabled(grpc || self.open, egui::Button::new(label))
            .on_hover_text(
                "Edit the gRPC messages as JSON with the stored schema; Apply encodes them \
                 back into the body",
            )
            .clicked()
        {
            if self.open {
                *self = Self::default();
            } else {
                self.read(backend, msg, request, path);
            }
        }
    }

    /// The editor panel; returns the new message bytes once Apply's
    /// encoding is back. `msg` is the editor's current bytes.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        backend: &Backend,
        msg: &[u8],
        request: bool,
        path: Option<&str>,
    ) -> Option<Vec<u8>> {
        if !self.open {
            return None;
        }
        if let Some(rx) = &self.decoding {
            match rx.try_recv() {
                Ok(Ok(v)) => {
                    self.decoding = None;
                    match edit_messages(&v) {
                        Ok((msgs, info)) => {
                            self.msgs = msgs;
                            self.info = info;
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                Ok(Err(e)) => {
                    self.decoding = None;
                    self.error = Some(e);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.decoding = None;
                    self.error = Some("the call ended without an answer".into());
                }
            }
        }
        let mut out = None;
        if let Some(rx) = &self.encoding {
            match rx.try_recv() {
                Ok(Ok(r)) => {
                    self.encoding = None;
                    match r.error {
                        Some(e) => self.error = Some(format!("encoding failed: {e}")),
                        None => {
                            self.error = None;
                            out = Some(with_body(msg, &r.output));
                        }
                    }
                }
                Ok(Err(e)) => {
                    self.encoding = None;
                    self.error = Some(e);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.encoding = None;
                    self.error = Some("the call ended without an answer".into());
                }
            }
        }
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("gRPC messages as JSON");
                if !self.info.is_empty() {
                    ui.label(RichText::new(&self.info).weak());
                }
            });
            if self.decoding.is_some() {
                ui.label(RichText::new("Reading the body…").weak());
            }
            let mut remove = None;
            egui::ScrollArea::vertical()
                .id_salt("grpc-edit")
                .max_height(crate::panes::z(260.0))
                .show(ui, |ui| {
                    for (i, m) in self.msgs.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("Message {i}")).strong());
                            ui.label(RichText::new(&m.type_name).weak());
                            if ui
                                .small_button("✕")
                                .on_hover_text("Remove this message")
                                .clicked()
                            {
                                remove = Some(i);
                            }
                        });
                        ui.add(
                            egui::TextEdit::multiline(&mut m.text)
                                .code_editor()
                                .desired_rows(4)
                                .desired_width(f32::INFINITY),
                        );
                    }
                });
            if let Some(i) = remove {
                self.msgs.remove(i);
            }
            ui.horizontal(|ui| {
                let busy = self.encoding.is_some() || self.decoding.is_some();
                if ui
                    .add_enabled(!busy, egui::Button::new(RichText::new("Apply").strong()))
                    .on_hover_text(
                        "Encode the messages with the schema (the <@grpc(type)> tag) and put \
                         them in the body; Content-Length follows when there is one",
                    )
                    .clicked()
                {
                    let pairs: Vec<(String, String)> = self
                        .msgs
                        .iter()
                        .map(|m| (m.type_name.clone(), m.text.clone()))
                        .collect();
                    match tagged_body(&pairs, self.web_text) {
                        Ok(tags) => {
                            self.error = None;
                            self.encoding = Some(backend.expand_polled(tags));
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                let ty = self.msgs.first().map(|m| m.type_name.clone());
                if let Some(ty) = ty
                    && ui
                        .add_enabled(!busy, egui::Button::new("+ message"))
                        .on_hover_text("Add an empty message of the same type")
                        .clicked()
                {
                    self.msgs.push(EditMsg {
                        type_name: ty,
                        text: "{}".into(),
                    });
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Read again"))
                    .on_hover_text("Read the body in the editor again (your JSON edits are lost)")
                    .clicked()
                {
                    self.read(backend, msg, request, path);
                }
                if self.encoding.is_some() {
                    ui.label(RichText::new("Encoding…").weak());
                }
            });
            if let Some(e) = &self.error {
                ui.label(RichText::new(e).color(RED));
            }
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H2: &[u8] = b":method: POST\r\n:scheme: http\r\n:authority: a:1\r\n:path: /pkg.Shop/Buy\r\ncontent-type: application/grpc\r\ngrpc-encoding: identity\r\n\r\n\x00\x00\x00\x00\x02\x08\x07";
    const H1: &[u8] = b"POST http://a/pkg.Shop/Buy?x=1 HTTP/1.1\r\nHost: a\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: 7\r\n\r\n\x00\x00\x00\x00\x02\x08\x07";

    #[test]
    fn heads_name_the_call_and_the_content_type() {
        let (end, sep) = split(H2).unwrap();
        assert_eq!(sep, 4);
        let head = &H2[..end];
        assert!(is_grpc(head));
        assert_eq!(header_value(head, ":path"), Some("/pkg.Shop/Buy"));
        assert_eq!(call_path(head).as_deref(), Some("/pkg.Shop/Buy"));
        let (end, _) = split(H1).unwrap();
        assert!(is_grpc(&H1[..end]));
        assert_eq!(call_path(&H1[..end]).as_deref(), Some("/pkg.Shop/Buy"));
        assert!(!is_grpc(
            b"GET / HTTP/1.1\r\nContent-Type: application/json"
        ));
        assert!(!is_grpc_type("text/plain"));
    }

    #[test]
    fn a_new_body_sets_content_length_and_keeps_the_rest() {
        let out = with_body(H1, b"\x00\x00\x00\x00\x00");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Content-Length: 5\r\n"), "{text}");
        assert!(text.contains("Host: a\r\n"));
        assert!(out.ends_with(b"\r\n\r\n\x00\x00\x00\x00\x00"));
        // No Content-Length (HTTP/2): the head stays byte for byte.
        let out = with_body(H2, b"xy");
        let (end, _) = split(H2).unwrap();
        assert_eq!(&out[..end], &H2[..end]);
        assert!(out.ends_with(b"\r\n\r\nxy"));
    }

    #[test]
    fn the_decode_request_carries_the_body_and_the_call() {
        let r = decode_request(H2, true, None).unwrap();
        assert_eq!(r["path"], "/pkg.Shop/Buy");
        assert_eq!(r["content_type"], "application/grpc");
        assert_eq!(r["encoding"], "identity");
        assert_eq!(r["request"], true);
        assert_eq!(r["body"], "AAAAAAIIBw==");
        let r = decode_request(H2, false, Some("/x.Y/Z")).unwrap();
        assert_eq!(r["path"], "/x.Y/Z");
        assert!(decode_request(b"GET / HTTP/1.1\r\n\r\n", true, None).is_none());
    }

    #[test]
    fn messages_become_tags_that_parse() {
        let msgs = vec![
            ("pkg.Item".to_string(), "{\"id\": \"7\"}".to_string()),
            (".pkg.Item".to_string(), "{}".to_string()),
        ];
        let tags = tagged_body(&msgs, false).unwrap();
        let text = String::from_utf8(tags.clone()).unwrap();
        assert!(text.starts_with("<@grpc(pkg.Item)><@raw>{\"id\": \"7\"}</@raw></@grpc>"));
        assert!(
            oxytalon_transform::check(&tags, &oxytalon_transform::Limits::default()).is_ok(),
            "{text}"
        );
        let web = tagged_body(&msgs, true).unwrap();
        assert!(web.starts_with(b"<@base64>"));
        assert!(tagged_body(&[("t".into(), "{nope".into())], false).is_err());
        assert!(tagged_body(&[("t".into(), "\"</@raw>\"".into())], false).is_err());
        assert!(tagged_body(&[(" ".into(), "{}".into())], false).is_err());
    }

    #[test]
    fn decoded_bodies_become_editable_messages_only_with_a_schema() {
        let v = json!({
            "type_name": "pkg.Item",
            "method": {"path": "/pkg.Shop/Buy"},
            "messages": [{"index": 0, "json": {"id": "7"}, "compressed": true}],
            "trailers": [],
        });
        let (msgs, info) = edit_messages(&v).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].type_name, "pkg.Item");
        assert!(msgs[0].text.contains("\"id\": \"7\""));
        assert!(info.starts_with("/pkg.Shop/Buy · 1 message(s) of pkg.Item"));
        assert!(info.contains("uncompressed"));
        // No schema: raw fields only.
        let raw = json!({"messages": [{"index": 0, "raw_text": "1: 7"}]});
        assert!(edit_messages(&raw).unwrap_err().contains("grpc schema add"));
        // A message that did not fit the type.
        let bad = json!({"type_name": "pkg.Item", "messages": [{"index": 0, "error": "bad"}]});
        assert!(
            edit_messages(&bad)
                .unwrap_err()
                .contains("does not fit pkg.Item: bad")
        );
        assert_eq!(edit_messages(&json!({"error": "x"})).unwrap_err(), "x");
    }

    #[test]
    fn summaries_and_statuses_read_the_decoded_json() {
        let d = json!({"wire": "grpc", "codec": "proto", "type_name": "pkg.Item",
                       "method": {"path": "/pkg.Shop/Buy"}});
        assert_eq!(
            summary(&d, &json!(3)),
            "grpc · /pkg.Shop/Buy · type pkg.Item · schema of API #3"
        );
        assert!(summary(&d, &Value::Null).ends_with("no schema: fields by number"));
        let (line, ok) =
            status_line(&json!({"code": 7, "name": "PERMISSION_DENIED", "message": "no"})).unwrap();
        assert_eq!(line, "status 7 PERMISSION_DENIED: no");
        assert!(!ok);
        assert!(status_line(&json!({"code": 0, "name": "OK"})).unwrap().1);
        assert!(status_line(&Value::Null).is_none());
        assert_eq!(
            message_text(&json!({"raw_text": "1: 7"})).as_deref(),
            Some("1: 7")
        );
    }
}
