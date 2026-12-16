//! gRPC in the API view (module `api`): the **gRPC** tab of a model made
//! from Protocol Buffers schemas (services with their methods, the message
//! types, and an example of any message as JSON, from `GrpcSchemas`), and
//! the **gRPC reflection** form, which starts the `grpc_reflect` job
//! (`StartGrpcReflect`) to fetch a server's schemas and store them as a
//! model. The daemon does the work; this file only asks and shows.

use std::sync::mpsc::{Receiver, TryRecvError};

use eframe::egui::{self, RichText};
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED};
use crate::client::{GrpcCall, Reply};

/// Most message types listed at once.
const MESSAGES_SHOWN: usize = 400;

/// A call in flight or its answer.
enum Call<T> {
    Pending(Receiver<Result<T, String>>),
    Done(Result<T, String>),
}

impl<T> Call<T> {
    /// Take the answer when it is there.
    fn poll(&mut self) {
        if let Call::Pending(rx) = self {
            match rx.try_recv() {
                Ok(r) => *self = Call::Done(r),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    *self = Call::Done(Err("the call ended without an answer".into()))
                }
            }
        }
    }
}

/// The gRPC tab and the reflection form.
pub(crate) struct GrpcUi {
    /// The model the tab shows, and its services and messages.
    api: Option<i64>,
    summary: Option<Call<Value>>,
    filter: String,
    /// The message whose example is shown, and the example.
    example: Option<(String, Call<Value>)>,
    // The reflection form.
    pub reflect_open: bool,
    url: String,
    title: String,
    host: String,
    store: bool,
    max_requests: u32,
    reflect: Option<(bool, Call<pb::Job>)>,
}

impl Default for GrpcUi {
    fn default() -> Self {
        Self {
            api: None,
            summary: None,
            filter: String::new(),
            example: None,
            reflect_open: false,
            url: String::new(),
            title: String::new(),
            host: String::new(),
            store: true,
            max_requests: 200,
            reflect: None,
        }
    }
}

/// `StartGrpcReflect`'s request.
pub(crate) fn reflect_request(
    url: &str,
    title: &str,
    host: &str,
    store: bool,
    max_requests: u32,
    dry_run: bool,
) -> Value {
    let mut r = json!({
        "url": url.trim(),
        "store": store,
        "max_requests": max_requests,
        "dry_run": dry_run,
    });
    if !title.trim().is_empty() {
        r["title"] = json!(title.trim());
    }
    if !host.trim().is_empty() {
        r["host"] = json!(host.trim());
    }
    r
}

/// A method in one line: name, input → output, and its marks.
pub(crate) fn method_line(m: &Value) -> String {
    let mut line = format!(
        "{}({}) → {}",
        m["name"].as_str().unwrap_or(""),
        stream(m["client_streaming"].as_bool(), m["input"].as_str()),
        stream(m["server_streaming"].as_bool(), m["output"].as_str())
    );
    if m["safe"].as_bool() == Some(true) {
        line.push_str("  · no side effects");
    }
    if m["deprecated"].as_bool() == Some(true) {
        line.push_str("  · deprecated");
    }
    line
}

fn stream(on: Option<bool>, ty: Option<&str>) -> String {
    let ty = ty.unwrap_or("");
    if on == Some(true) {
        format!("stream {ty}")
    } else {
        ty.to_string()
    }
}

/// The message types the filter keeps (case-insensitive substring).
pub(crate) fn filtered<'a>(messages: &'a [Value], filter: &str) -> Vec<&'a str> {
    let f = filter.trim().to_ascii_lowercase();
    messages
        .iter()
        .filter_map(Value::as_str)
        .filter(|m| f.is_empty() || m.to_ascii_lowercase().contains(&f))
        .collect()
}

impl App {
    /// The reflection form, under the API view's top bar while open.
    pub(super) fn grpc_reflect_form(&mut self, ui: &mut egui::Ui) {
        if !self.apiwb.grpc.reflect_open {
            return;
        }
        let mut started = None;
        if let Some((_, call)) = &mut self.apiwb.grpc.reflect {
            call.poll();
        }
        egui::Frame::group(ui.style()).show(ui, |ui| {
            let g = &mut self.apiwb.grpc;
            ui.horizontal_wrapped(|ui| {
                ui.strong("gRPC reflection");
                ui.label(
                    RichText::new(
                        "Ask a server for its schemas (grpc.reflection v1, then v1alpha) and \
                         store them as a model.",
                    )
                    .weak(),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Server URL");
                ui.add(
                    egui::TextEdit::singleline(&mut g.url)
                        .hint_text("https://api.example:443 or http://host:50051 (h2c)")
                        .desired_width(crate::panes::z(300.0)),
                );
                ui.label("Title");
                ui.add(
                    egui::TextEdit::singleline(&mut g.title).desired_width(crate::panes::z(140.0)),
                );
                ui.label("Host").on_hover_text(
                    "The virtual host to ask about (the :authority); empty: the URL's",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut g.host).desired_width(crate::panes::z(120.0)),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut g.store, "Store as a model")
                    .on_hover_text("Off: only list what the server answers");
                ui.label("Max requests");
                ui.add(egui::DragValue::new(&mut g.max_requests).range(1..=2000));
                let busy = matches!(g.reflect, Some((_, Call::Pending(_))));
                let ready = !g.url.trim().is_empty() && !busy;
                for (label, dry) in [("Preview", true), ("Start", false)] {
                    if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                        let req = reflect_request(
                            &g.url,
                            &g.title,
                            &g.host,
                            g.store,
                            g.max_requests,
                            dry,
                        );
                        g.reflect = Some((dry, Call::Pending(self.backend.grpc_reflect(req))));
                    }
                }
                if ui.button("Close").clicked() {
                    g.reflect_open = false;
                }
            });
            match &g.reflect {
                Some((_, Call::Pending(_))) => {
                    ui.label(RichText::new("Asking the daemon…").weak());
                }
                Some((true, Call::Done(Ok(j)))) => {
                    ui.label(
                        RichText::new(format!(
                            "Preview: {} (at most {} requests); nothing sent.",
                            j.message.as_deref().unwrap_or("reflection"),
                            j.total
                        ))
                        .weak(),
                    );
                }
                Some((false, Call::Done(Ok(j)))) => {
                    ui.label(
                        RichText::new(format!(
                            "Started job #{}: it shows in the Fuzzer's job list; the model \
                             appears here when it ends (Refresh).",
                            j.id
                        ))
                        .color(GREEN),
                    );
                }
                Some((_, Call::Done(Err(e)))) => {
                    ui.label(RichText::new(e).color(RED));
                }
                None => {}
            }
        });
        // A started job goes to the Fuzzer's list once.
        if let Some((false, Call::Done(Ok(j)))) = &self.apiwb.grpc.reflect
            && j.id != 0
            && self.apiwb.grpc_started != Some(j.id)
        {
            started = Some(j.clone());
        }
        if let Some(j) = started {
            self.apiwb.grpc_started = Some(j.id);
            self.fuzzer_reply(Reply::JobStarted(Box::new(j)));
        }
    }

    pub(super) fn reload_grpc(&mut self, id: i64) {
        let g = &mut self.apiwb.grpc;
        g.api = Some(id);
        g.example = None;
        g.summary = Some(Call::Pending(
            self.backend
                .grpc_json(GrpcCall::Schemas, json!({ "api": id })),
        ));
    }

    pub(super) fn api_grpc_tab(&mut self, ui: &mut egui::Ui, id: i64) {
        if self.apiwb.grpc.api != Some(id) {
            self.reload_grpc(id);
        }
        let g = &mut self.apiwb.grpc;
        if let Some(c) = &mut g.summary {
            c.poll();
        }
        if let Some((_, c)) = &mut g.example {
            c.poll();
        }
        let summary = match &g.summary {
            Some(Call::Done(Ok(v))) => v.clone(),
            Some(Call::Done(Err(e))) => {
                ui.label(RichText::new(e).color(RED));
                return;
            }
            _ => {
                ui.label(RichText::new("Loading the schemas…").weak());
                return;
            }
        };
        let mut pick: Option<String> = None;
        // The example of the message picked last.
        if let Some((name, c)) = &g.example {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(format!("Example {name}"));
                    if let Call::Done(Ok(v)) = c {
                        let text = serde_json::to_string_pretty(&v["example"]).unwrap_or_default();
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(text);
                        }
                        let tag = format!("<@grpc({name})>{}</@grpc>", v["example"]);
                        if ui
                            .small_button("Copy as tag")
                            .on_hover_text(
                                "The message in a <@grpc(type)> transform tag, to paste in a \
                                 Replay body (with expand tags on)",
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(tag);
                        }
                    }
                });
                match c {
                    Call::Pending(_) => {
                        ui.label(RichText::new("Loading…").weak());
                    }
                    Call::Done(Ok(v)) => {
                        let text = serde_json::to_string_pretty(&v["example"]).unwrap_or_default();
                        let mut t = text.as_str();
                        ui.add(
                            egui::TextEdit::multiline(&mut t)
                                .code_editor()
                                .desired_rows(1)
                                .desired_width(f32::INFINITY),
                        );
                    }
                    Call::Done(Err(e)) => {
                        ui.label(RichText::new(e).color(RED));
                    }
                }
            });
        }
        let services = summary["services"].as_array().cloned().unwrap_or_default();
        ui.label(
            RichText::new(format!(
                "{} service(s), {} message type(s). Click a type for an example message.",
                services.len(),
                summary["messages"].as_array().map_or(0, Vec::len)
            ))
            .weak(),
        );
        for s in &services {
            let title = format!(
                "{}  ({})",
                s["name"].as_str().unwrap_or(""),
                s["file"].as_str().unwrap_or("")
            );
            egui::CollapsingHeader::new(RichText::new(title).strong())
                .id_salt(("grpc-service", id, s["name"].as_str()))
                .default_open(services.len() <= 4)
                .show(ui, |ui| {
                    for m in s["methods"].as_array().into_iter().flatten() {
                        ui.horizontal_wrapped(|ui| {
                            let color = if m["safe"].as_bool() == Some(true) {
                                GREEN
                            } else {
                                AMBER
                            };
                            ui.label(RichText::new(method_line(m)).monospace().color(color))
                                .on_hover_text(m["path"].as_str().unwrap_or(""));
                            for side in ["input", "output"] {
                                if let Some(t) = m[side].as_str()
                                    && ui
                                        .small_button(side)
                                        .on_hover_text(format!("An example {t}"))
                                        .clicked()
                                {
                                    pick = Some(t.to_string());
                                }
                            }
                        });
                    }
                });
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Message types");
            ui.label("Filter");
            ui.add(egui::TextEdit::singleline(&mut g.filter).desired_width(crate::panes::z(200.0)));
        });
        let messages = summary["messages"].as_array().cloned().unwrap_or_default();
        let shown = filtered(&messages, &g.filter);
        for m in shown.iter().take(MESSAGES_SHOWN) {
            if ui.link(RichText::new(*m).monospace()).clicked() {
                pick = Some(m.to_string());
            }
        }
        if shown.len() > MESSAGES_SHOWN {
            ui.label(
                RichText::new(format!("… {} more: filter", shown.len() - MESSAGES_SHOWN)).weak(),
            );
        }
        if let Some(name) = pick {
            let rx = self
                .backend
                .grpc_json(GrpcCall::Schemas, json!({ "api": id, "message": name }));
            self.apiwb.grpc.example = Some((name, Call::Pending(rx)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reflection_request_leaves_empty_fields_out() {
        let r = reflect_request(" http://h:50051 ", "", "", true, 200, true);
        assert_eq!(
            r,
            json!({"url": "http://h:50051", "store": true, "max_requests": 200, "dry_run": true})
        );
        let r = reflect_request("https://h", "Shop", "inner", false, 5, false);
        assert_eq!(r["title"], "Shop");
        assert_eq!(r["host"], "inner");
        assert_eq!(r["store"], false);
    }

    #[test]
    fn methods_and_messages_read_the_summary() {
        let m = json!({"name": "Watch", "input": "pkg.Q", "output": "pkg.Item",
                       "server_streaming": true, "safe": true, "deprecated": true});
        assert_eq!(
            method_line(&m),
            "Watch(pkg.Q) → stream pkg.Item  · no side effects  · deprecated"
        );
        let msgs = vec![
            json!("pkg.Item"),
            json!("pkg.Query"),
            json!("google.protobuf.Empty"),
        ];
        assert_eq!(filtered(&msgs, "PKG"), vec!["pkg.Item", "pkg.Query"]);
        assert_eq!(filtered(&msgs, "").len(), 3);
    }
}
