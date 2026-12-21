//! Message panes (like Caido's Panes plugin): the project's own view tabs
//! on messages. The daemon keeps and runs them (`RunMessagePanes`); this
//! file asks it for a flow's (History, Site map, Fuzzer) or an editor's
//! (Replay, Intercept) panes and draws the tabs and their output. A pane
//! with nothing to show for a message has no tab there.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::mpsc::{Receiver, TryRecvError};

use egui::RichText;
use serde_json::{Value, json};

use super::RED;
use crate::client::{Backend, PanesCall};
use crate::editor::{ByteEditor, Panes};

/// Wait this long after an edit before running the panes again (seconds).
const DEBOUNCE: f64 = 0.4;

/// What one pane shows for a message.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct PaneResult {
    pub id: String,
    pub title: String,
    /// On the response side (else the request side).
    pub response: bool,
    /// `text`, `json` or `hex`.
    pub render: String,
    /// The output (empty for an error).
    pub bytes: Vec<u8>,
    pub error: Option<String>,
    pub notes: Vec<String>,
    /// The steps, as labels.
    pub steps: Vec<String>,
    pub workflow: Option<String>,
}

/// The panes in a `RunMessagePanes` reply that have something to show
/// (output or an error).
pub(super) fn parse_results(v: &Value) -> Vec<PaneResult> {
    let strs = |x: &Value| -> Vec<String> {
        x.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    v["panes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|p| matches!(p["state"].as_str(), Some("ok" | "error")))
                .map(|p| {
                    let bytes = match (p["text"].as_str(), p["base64"].as_str()) {
                        (Some(t), _) => t.as_bytes().to_vec(),
                        (None, Some(b)) => oxytalon_codec::run(
                            oxytalon_codec::Op {
                                dir: oxytalon_codec::Dir::Decode,
                                codec: oxytalon_codec::Codec::Base64,
                            },
                            b.as_bytes(),
                        )
                        .map(|o| o.bytes)
                        .unwrap_or_default(),
                        _ => Vec::new(),
                    };
                    PaneResult {
                        id: p["id"].as_str().unwrap_or_default().to_string(),
                        title: p["title"].as_str().unwrap_or_default().to_string(),
                        response: p["side"].as_str() == Some("response"),
                        render: p["render"].as_str().unwrap_or("text").to_string(),
                        bytes,
                        error: p["error"].as_str().map(str::to_string),
                        notes: strs(&p["notes"]),
                        steps: strs(&p["steps"]),
                        workflow: p["workflow"].as_str().map(str::to_string),
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn hash_of(h: impl Hash) -> u64 {
    let mut s = DefaultHasher::new();
    h.hash(&mut s);
    s.finish()
}

/// The panes of one message, run by the daemon when the message changes.
#[derive(Default)]
pub(super) struct PaneRuns {
    key: Option<u64>,
    /// A run waiting for its debounce (time, request).
    due: Option<(f64, Value)>,
    pending: Option<Receiver<Result<Value, String>>>,
    results: Vec<PaneResult>,
    error: Option<String>,
}

impl PaneRuns {
    /// The panes of stored flow `flow`, shown in `location`; run again when
    /// the flow, the location or the panes (`gen`) change.
    pub fn for_flow(&mut self, backend: &Backend, flow: i64, location: &str, generation: u64) {
        let key = hash_of(("flow", flow, location, generation));
        if self.key == Some(key) {
            return;
        }
        self.key = Some(key);
        self.results.clear();
        self.error = None;
        self.due = None;
        self.pending =
            Some(backend.panes_json(PanesCall::Run, json!({"flow": flow, "location": location})));
    }

    /// The panes of message bytes (an editor's), shown in `location`.
    /// `ident` names the bytes (the editors' generations): they are read
    /// only when it changes. A change waits [`DEBOUNCE`] seconds, so typing
    /// does not run them on every key; the tabs stay as they were meanwhile.
    pub fn for_bytes(
        &mut self,
        ctx: &egui::Context,
        ident: u64,
        bytes: impl FnOnce() -> (Vec<u8>, Option<Vec<u8>>),
        location: &str,
        generation: u64,
    ) {
        let key = hash_of(("bytes", ident, location, generation));
        if self.key == Some(key) {
            return;
        }
        self.key = Some(key);
        let b64 = |b: &[u8]| -> String {
            oxytalon_codec::text::base64_encode(b, false)
                .into_iter()
                .map(char::from)
                .collect()
        };
        let (request, response) = bytes();
        let mut req = json!({"request": b64(&request), "location": location});
        if let Some(r) = response {
            req["response"] = json!(b64(&r));
        }
        let now = ctx.input(|i| i.time);
        self.due = Some((now + DEBOUNCE, req));
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(DEBOUNCE));
    }

    /// Take a finished run; start a due one.
    pub fn poll(&mut self, ctx: &egui::Context, backend: &Backend) {
        if let Some((at, _)) = &self.due {
            let now = ctx.input(|i| i.time);
            if now >= *at && self.pending.is_none() {
                let (_, req) = self.due.take().expect("checked");
                self.pending = Some(backend.panes_json(PanesCall::Run, req));
            } else if now < *at {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64(at - now));
            }
        }
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(Ok(v)) => {
                    self.results = parse_results(&v);
                    self.error = None;
                    self.pending = None;
                }
                Ok(Err(e)) => {
                    self.results.clear();
                    self.error = Some(e);
                    self.pending = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.pending = None,
            }
        }
    }

    /// A run is on its way (or due).
    pub fn loading(&self) -> bool {
        self.pending.is_some() || self.due.is_some()
    }

    /// The panes of one side.
    pub fn side(&self, response: bool) -> impl Iterator<Item = &PaneResult> {
        self.results.iter().filter(move |r| r.response == response)
    }

    fn get(&self, id: &str, response: bool) -> Option<&PaneResult> {
        self.side(response).find(|r| r.id == id)
    }
}

/// The pane tabs of one side, and the output of the one selected.
pub(super) struct PaneTabs {
    /// The pane shown instead of the message (its id).
    pub selected: Option<String>,
    view: ByteEditor,
    shown: Option<u64>,
}

impl PaneTabs {
    pub fn new(salt: &'static str) -> Self {
        let mut view = ByteEditor::new(salt, true).with_decoder_button();
        view.panes = Panes::Text;
        Self {
            selected: None,
            view,
            shown: None,
        }
    }

    /// A tab per pane of this side, after the caller's own tabs. Returns
    /// true when the person picked one (the caller then leaves its modes).
    pub fn tabs(&mut self, ui: &mut egui::Ui, runs: &PaneRuns, response: bool) -> bool {
        let mut picked = false;
        let mut any = false;
        for r in runs.side(response) {
            if !any {
                ui.separator();
                any = true;
            }
            let on = self.selected.as_deref() == Some(r.id.as_str());
            let mut label = RichText::new(&r.title);
            if r.error.is_some() {
                label = label.color(RED);
            }
            let mut hover = format!("Message pane {}", r.id);
            if !r.steps.is_empty() {
                hover.push_str(&format!(": {}", r.steps.join(" → ")));
            }
            if let Some(w) = &r.workflow {
                hover.push_str(&format!(" → workflow {w}"));
            }
            if ui
                .selectable_label(on, label)
                .on_hover_text(hover)
                .clicked()
                && !on
            {
                self.selected = Some(r.id.clone());
                picked = true;
            }
        }
        if runs.loading() && runs.side(response).next().is_none() {
            ui.add(egui::Spinner::new().size(crate::panes::z(10.0)));
        }
        // A pane this message does not have: back to the caller's modes,
        // once the run has answered.
        if !runs.loading()
            && let Some(id) = &self.selected
            && runs.get(id, response).is_none()
        {
            self.selected = None;
        }
        picked
    }

    /// Draw the selected pane's output; false when none is selected (the
    /// caller draws the message).
    pub fn show(&mut self, ui: &mut egui::Ui, runs: &PaneRuns, response: bool) -> bool {
        let Some(id) = self.selected.clone() else {
            return false;
        };
        let Some(r) = runs.get(&id, response) else {
            // Loading: keep the tab, wait for the answer.
            ui.spinner();
            return true;
        };
        let mut chain = r.steps.join(" → ");
        if let Some(w) = &r.workflow {
            if !chain.is_empty() {
                chain.push_str(" → ");
            }
            chain.push_str(&format!("workflow {w}"));
        }
        ui.label(RichText::new(chain).weak());
        for n in &r.notes {
            ui.label(RichText::new(n).weak());
        }
        if let Some(e) = &r.error {
            ui.label(RichText::new(e).color(RED));
            return true;
        }
        let key = hash_of((&r.id, &r.bytes, &r.render));
        if self.shown != Some(key) {
            self.view.panes = if r.render == "hex" {
                Panes::Hex
            } else {
                Panes::Text
            };
            self.view.set(r.bytes.clone());
            self.shown = Some(key);
        }
        self.view.show(ui);
        true
    }
}

/// A request for a held response that has none: method, target and host
/// are enough for a pane's `when` query.
pub(super) fn stand_in_request(method: &str, target: &str, host: &str) -> Vec<u8> {
    let method = if method.is_empty() { "GET" } else { method };
    let target = if target.is_empty() { "/" } else { target };
    format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_keep_output_and_errors_and_drop_empty_ones() {
        let v = json!({"panes": [
            {"id": "a", "title": "A", "side": "request", "render": "text", "state": "ok",
             "text": "hello", "steps": ["decode jwt"], "notes": ["n"]},
            {"id": "b", "title": "B", "side": "response", "render": "hex", "state": "ok",
             "base64": "AAEC"},
            {"id": "c", "title": "C", "side": "response", "state": "error", "error": "bad"},
            {"id": "d", "title": "D", "side": "response", "state": "empty", "reason": "no match"}
        ]});
        let r = parse_results(&v);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].bytes, b"hello");
        assert!(!r[0].response);
        assert_eq!(r[0].steps, vec!["decode jwt"]);
        assert_eq!(r[1].bytes, vec![0, 1, 2]);
        assert_eq!(r[1].render, "hex");
        assert_eq!(r[2].error.as_deref(), Some("bad"));
    }

    #[test]
    fn a_stand_in_request_names_the_call() {
        assert_eq!(
            stand_in_request("POST", "/x", "h"),
            b"POST /x HTTP/1.1\r\nHost: h\r\n\r\n"
        );
        assert_eq!(
            stand_in_request("", "", "h"),
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"
        );
    }
}
