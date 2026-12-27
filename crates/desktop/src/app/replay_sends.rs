//! Replay's **Sends** list, and looking back at a send. The draft (the
//! request being edited, the one Send sends) and a past send are told apart:
//! picking a send shows the request that went out, read-only, with its
//! response, and the draft waits untouched until the person goes back to it.

use egui::RichText;

use super::{AMBER, App, RED, ReplayTab, VIEW_BYTES, message_bytes, status_color};
use crate::client::FlowPurpose;
use crate::editor::ByteEditor;
use crate::state;
use oxytalon_api::pb;

/// The past send on view, if any (none: the draft is).
pub(super) struct Sends {
    /// The request that was sent.
    pub view: ByteEditor,
    past: Option<Past>,
}

struct Past {
    flow: i64,
    /// Filled in once the flow has arrived.
    request: Option<Request>,
    /// Show the request as it was written, before OxyTalon changed it.
    written: bool,
    /// The response side as the draft had it, to put back.
    draft: DraftResponse,
}

/// A past send's request.
#[derive(Debug, Default, PartialEq)]
struct Request {
    sent: Vec<u8>,
    /// As written, when expanding tags or a session profile changed it.
    written: Option<Vec<u8>>,
    /// Only the start of the request is here.
    cut: bool,
}

struct DraftResponse {
    shown: Option<i64>,
    title: String,
    bytes: Vec<u8>,
    note: Option<String>,
}

impl Default for Sends {
    fn default() -> Self {
        Self {
            view: ByteEditor::new("replay-sent", true)
                .with_pane(crate::theme::MessagePane::Request)
                .with_decoder_button()
                .with_pipes()
                .with_rules(),
            past: None,
        }
    }
}

impl Sends {
    /// The flow of the past send on view.
    pub fn flow(&self) -> Option<i64> {
        self.past.as_ref().map(|p| p.flow)
    }

    /// The past send on view shows the request as it was written.
    pub fn as_written(&self) -> bool {
        self.past.as_ref().is_some_and(|p| p.written)
    }

    /// Forget the past send; the caller sets the response side itself.
    pub fn clear(&mut self) {
        self.past = None;
        self.view.set(Vec::new());
    }

    /// The flow of the past send on view arrived.
    pub fn arrived(&mut self, f: &pb::Flow) {
        if let Some(p) = &mut self.past
            && p.flow == f.id
        {
            let r = request_of(f);
            self.view.set(r.sent.clone());
            p.request = Some(r);
        }
    }

    /// Switch between the request as sent and as written.
    fn show_written(&mut self, written: bool) {
        let Some(p) = &mut self.past else { return };
        let Some(r) = &p.request else { return };
        if p.written != written {
            p.written = written;
            let bytes = match (&r.written, written) {
                (Some(w), true) => w,
                _ => &r.sent,
            };
            self.view.set(bytes.clone());
        }
    }
}

fn request_of(f: &pb::Flow) -> Request {
    let cut = |m: &pb::FlowMessage| {
        m.body_capture_truncated
            || [&m.head, &m.body]
                .into_iter()
                .flatten()
                .any(|p| p.truncated)
    };
    let request = f.request.as_ref();
    let written = f.original_request.as_ref();
    Request {
        sent: request.map(message_bytes).unwrap_or_default(),
        written: written.map(message_bytes),
        cut: request.is_some_and(cut) || written.is_some_and(cut),
    }
}

impl App {
    /// Show a past send: its request, read-only, and its response.
    fn replay_show_send(&mut self, flow: i64) {
        let draft = match self.replay_sends.past.take() {
            Some(p) => p.draft,
            None => DraftResponse {
                shown: self.response_shown,
                title: std::mem::take(&mut self.response_title),
                bytes: self.response_view.bytes().to_vec(),
                note: self.replay_note.take(),
            },
        };
        self.replay_sends.past = Some(Past {
            flow,
            request: None,
            written: false,
            draft,
        });
        // Never one send's bytes under another's number.
        self.replay_sends.view.set(Vec::new());
        self.response_view.set(Vec::new());
        self.response_title = format!("#{flow}");
        self.response_shown = Some(flow);
        self.replay_tab = ReplayTab::Response;
        self.backend
            .get_flow(flow, 0, VIEW_BYTES, FlowPurpose::ReplayResponse);
    }

    /// Back to the request being edited, with the response it had.
    pub(super) fn replay_to_draft(&mut self) {
        if let Some(p) = self.replay_sends.past.take() {
            self.replay_sends.clear();
            self.response_shown = p.draft.shown;
            self.response_title = p.draft.title;
            self.response_view.set(p.draft.bytes);
            self.replay_note = p.draft.note;
        }
    }

    /// Edit a copy of the past send on view: a new version of the draft, so
    /// the version edited so far stays as it is. The send's response stays,
    /// as it answers this request.
    fn replay_copy_send(&mut self) {
        let Some(flow) = self.replay_sends.flow() else {
            return;
        };
        let bytes = self.replay_sends.view.bytes().to_vec();
        self.replay_sends.clear();
        if let Some(b) =
            self.replay_versions
                .add(self.replay_editor.bytes(), format!("#{flow}"), bytes)
        {
            self.replay_editor.load(b);
        }
        self.log.info(format!(
            "request of send #{flow} copied into a new version of the draft"
        ));
    }

    /// The **Sends** list: the draft, then the sends, newest first.
    pub(super) fn replay_sends_ui(&mut self, ui: &mut egui::Ui) {
        ui.strong("Sends");
        let sends = match &mut self.replay {
            Some(r) => std::mem::take(&mut r.sends),
            None => return,
        };
        let on = self.replay_sends.flow();
        let ids = std::iter::once(None).chain(sends.iter().rev().map(|s| Some(s.flow_id)));
        let keys = crate::nav::ListNav::begin(ui, ids, Some(on));
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("sends")
            .auto_shrink(false)
            .show(ui, |ui| {
                let r = ui
                    .horizontal(|ui| {
                        let r = ui
                            .selectable_label(on.is_none(), RichText::new("✏ Draft").strong())
                            .on_hover_text("The request you are editing: Send sends this one");
                        ui.label(
                            RichText::new(if self.replay_editor.is_modified() {
                                "being edited"
                            } else {
                                "to send next"
                            })
                            .weak(),
                        );
                        r
                    })
                    .inner;
                keys.row(None, &r);
                if r.clicked() {
                    pick = Some(None);
                }
                if sends.is_empty() {
                    ui.label(RichText::new("Not sent yet.").weak());
                }
                for s in sends.iter().rev() {
                    ui.horizontal(|ui| {
                        let outcome = match (s.status, &s.error) {
                            (Some(st), _) => RichText::new(st.to_string()).color(status_color(
                                Some(st),
                                false,
                                ui.visuals().text_color(),
                            )),
                            (None, Some(e)) => RichText::new(format!("ERR {e}")).color(RED),
                            _ => RichText::new("—"),
                        };
                        let r = ui
                            .selectable_label(
                                on == Some(s.flow_id),
                                RichText::new(format!(
                                    "#{} {}",
                                    s.flow_id,
                                    state::clock(s.sent_ms)
                                ))
                                .monospace(),
                            )
                            .on_hover_text(
                                "Show the request that was sent and its response. Your draft is kept.",
                            );
                        keys.row(Some(s.flow_id), &r);
                        if r.clicked() {
                            pick = Some(Some(s.flow_id));
                        }
                        ui.label(outcome);
                        if let Some(d) = s.duration_ms {
                            ui.label(RichText::new(format!("{d} ms")).weak());
                        }
                        if ui
                            .small_button("A")
                            .on_hover_text("Diff: left side")
                            .clicked()
                        {
                            self.diff_a = s.flow_id.to_string();
                        }
                        if ui
                            .small_button("B")
                            .on_hover_text("Diff: right side")
                            .clicked()
                        {
                            self.diff_b = s.flow_id.to_string();
                        }
                    });
                }
            });
        if let Some(r) = &mut self.replay {
            r.sends = sends;
        }
        match pick {
            Some(None) => self.replay_to_draft(),
            Some(Some(flow)) if on != Some(flow) => self.replay_show_send(flow),
            // The open send again: its response, when the diff was shown.
            Some(Some(_)) => self.replay_tab = ReplayTab::Response,
            None => {}
        }
    }

    /// The request side while a past send is on view.
    pub(super) fn replay_sent_ui(&mut self, ui: &mut egui::Ui) {
        let Some(p) = &self.replay_sends.past else {
            return;
        };
        let at = self
            .replay
            .iter()
            .flat_map(|r| &r.sends)
            .find(|s| s.flow_id == p.flow)
            .map(|s| format!(" · {}", state::clock(s.sent_ms)))
            .unwrap_or_default();
        let title = format!("Sent request #{}{at} · read-only", p.flow);
        let (loaded, has_written, cut) = match &p.request {
            Some(r) => (true, r.written.is_some(), r.cut),
            None => (false, false, false),
        };
        let mut written = p.written;
        let (mut back, mut copy) = (false, false);
        // A filled strip, so that a past send is not taken for the draft.
        let strip = egui::Frame::new()
            .fill(AMBER.gamma_multiply(0.3))
            .corner_radius(4)
            .inner_margin(egui::Margin::symmetric(8, 4));
        let content = |ui: &mut egui::Ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).strong());
            back = ui
                .button("◀ Back to draft")
                .on_hover_text("The request you were editing, as you left it")
                .clicked();
            copy = ui
                .add_enabled(loaded && !cut, egui::Button::new("Edit a copy"))
                .on_hover_text(
                    "Open this request as a new version of the draft. The version you were editing keeps its tab.",
                )
                .on_disabled_hover_text(if cut {
                    "This request is too large to load whole here, and a copy would be cut short"
                } else {
                    "Loading…"
                })
                .clicked();
            if has_written {
                ui.separator();
                ui.selectable_value(&mut written, false, "As sent")
                    .on_hover_text("The bytes that went to the target");
                ui.selectable_value(&mut written, true, "As written")
                    .on_hover_text(
                        "The request before transform tags were expanded or the session profile was applied",
                    );
            }
            if !loaded {
                ui.label(RichText::new("Loading…").weak());
            }
        };
        strip.show(ui, |ui| ui.horizontal_wrapped(content));
        if back {
            return self.replay_to_draft();
        }
        if copy {
            return self.replay_copy_send();
        }
        self.replay_sends.show_written(written);
        self.replay_panes_update(ui.ctx());
        super::pane_tab_row(ui, &mut self.replay_req_tabs, &self.replay_panes, false);
        if !self.replay_req_tabs.show(ui, &self.replay_panes, false) {
            self.replay_sends.view.show(ui);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(head: &str, body: &str) -> pb::FlowMessage {
        let part = |s: &str| {
            Some(pb::Part {
                data: s.as_bytes().to_vec(),
                total_len: s.len() as u64,
                ..Default::default()
            })
        };
        pb::FlowMessage {
            head: part(head),
            body: part(body),
            ..Default::default()
        }
    }

    fn looking_at(flow: i64) -> Sends {
        Sends {
            past: Some(Past {
                flow,
                request: None,
                written: false,
                draft: DraftResponse {
                    shown: None,
                    title: String::new(),
                    bytes: Vec::new(),
                    note: None,
                },
            }),
            ..Default::default()
        }
    }

    #[test]
    fn a_send_shows_its_own_request_as_sent_or_as_written() {
        let mut s = looking_at(7);
        let flow = pb::Flow {
            id: 7,
            request: Some(message("POST / HTTP/1.1\r\n\r\n", "YQ==")),
            original_request: Some(message("POST / HTTP/1.1\r\n\r\n", "<@base64>a</@base64>")),
            ..Default::default()
        };
        // A late answer for another send changes nothing.
        s.arrived(&pb::Flow {
            id: 6,
            ..flow.clone()
        });
        assert!(s.view.bytes().is_empty());
        s.arrived(&flow);
        assert_eq!(s.view.bytes(), b"POST / HTTP/1.1\r\n\r\nYQ==");
        s.show_written(true);
        assert!(s.as_written() && s.view.bytes().ends_with(b"</@base64>"));
        s.show_written(false);
        assert!(s.view.bytes().ends_with(b"YQ=="));
        s.clear();
        assert!(s.flow().is_none() && s.view.bytes().is_empty());
    }

    #[test]
    fn a_request_cut_short_says_so() {
        let mut m = message("POST / HTTP/1.1\r\n\r\n", "abc");
        let flow = |m: &pb::FlowMessage| pb::Flow {
            request: Some(m.clone()),
            ..Default::default()
        };
        assert!(!request_of(&flow(&m)).cut);
        m.body.as_mut().unwrap().truncated = true;
        assert!(request_of(&flow(&m)).cut);
        m.body.as_mut().unwrap().truncated = false;
        m.body_capture_truncated = true;
        assert!(request_of(&flow(&m)).cut);
    }
}
