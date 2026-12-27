//! Small shortcuts around the editors and the Intercept queue: release
//! several held messages, leave a host or file type alone, a Replay session
//! from the clipboard, a match-and-replace rule from a selection, and an
//! OAST payload at the cursor.

use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::mpsc::{Receiver, TryRecvError};

use egui::RichText;
use oxytalon_api::pb;
use oxytalon_api::pb::skip_intercept_request::What;

use super::rule_dialog::RuleDialog;
use super::{App, GREEN, RED, View, mark_rows};
use crate::editor::OastAsk;
use crate::state::InterceptQueue;

#[derive(Default)]
pub(super) struct Quick {
    /// Held messages marked with Ctrl or Shift; empty: the selected one.
    pub held_marked: BTreeSet<u64>,
    /// Sent off together; their events are on their way.
    leaving: BTreeSet<u64>,
    /// The message on view went with its edits, apart from the others.
    edited_too: bool,
    oast: Vec<Mint>,
}

/// An OAST payload on its way to the editor that asked for it.
struct Mint {
    to: Target,
    ask: OastAsk,
    rx: Receiver<Result<serde_json::Value, String>>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Target {
    Held(u64),
    Replay(i64),
    /// An Intruder attack, by its tab's id.
    Attack(u64),
}

/// Picked in a held message's menu.
pub(super) enum HeldAsk {
    Skip(What),
    /// This message, or all marked when it is one of them.
    Release(u64, bool),
    /// Forward this request and hold the response to it.
    HoldResponse(u64),
}

impl Quick {
    pub fn is_marked(&self, id: u64, selected: Option<u64>) -> bool {
        self.held_marked.contains(&id) || (self.held_marked.is_empty() && Some(id) == selected)
    }

    /// `id` left the queue: the message to show next, if any stays.
    pub fn on_released(&mut self, queue: &InterceptQueue, id: u64) -> Option<u64> {
        self.held_marked.remove(&id);
        self.leaving.remove(&id);
        queue.neighbour(id, &self.leaving)
    }

    /// The right-click menu of a message in the queue.
    pub fn held_menu(&self, row: &egui::Response, it: &pb::InterceptedItem) -> Option<HeldAsk> {
        let mut ask = None;
        row.context_menu(|ui| {
            let n = match self.held_marked.contains(&it.id) {
                true => self.held_marked.len(),
                false => 1,
            };
            let what = if n > 1 {
                format!("the {n} marked")
            } else {
                format!("#{}", it.id)
            };
            if ui.button(format!("Forward {what}")).clicked() {
                ask = Some(HeldAsk::Release(it.id, false));
            }
            if n == 1
                && super::gets_response(it)
                && ui
                    .button(format!("Forward {what}, hold its response"))
                    .on_hover_text("Whatever the filter and the rules say about responses")
                    .clicked()
            {
                ask = Some(HeldAsk::HoldResponse(it.id));
            }
            if ui.button(format!("Drop {what}")).clicked() {
                ask = Some(HeldAsk::Release(it.id, true));
            }
            ui.separator();
            // Interception rules do not decide about WebSocket messages.
            ui.add_enabled_ui(!it.websocket, |ui| {
                let tip = "Adds an interception rule. What is held now stays held.";
                let off = "WebSocket messages are held by the filter, not by the rules";
                let mut skip = |text: String, what: What| {
                    let b = ui.button(text).on_hover_text(tip);
                    if b.on_disabled_hover_text(off).clicked() {
                        ask = Some(HeldAsk::Skip(what));
                    }
                };
                skip(
                    format!("Don't intercept {}", it.host),
                    What::Host(it.host.clone()),
                );
                let ext = &it.file_extension;
                if !ext.is_empty() {
                    skip(
                        format!("Don't intercept .{ext} files"),
                        What::FileExtension(ext.clone()),
                    );
                }
            });
        });
        ask
    }
}

/// What a rule for the bytes `range` of a message matches.
#[derive(Debug, PartialEq)]
struct Prefill {
    part: &'static str,
    header: String,
    regex: bool,
    pattern: String,
}

/// The part of the message the selection is in, and the text (or, when a
/// text field cannot hold it, a regex) that matches it.
fn prefill(raw: &[u8], range: Range<usize>, websocket: bool) -> Result<Prefill, String> {
    let picked = &raw[range.clone()];
    let head_end = if websocket { 0 } else { head_len(raw) };
    let (part, header) = if range.start >= head_end {
        ("body", String::new())
    } else if range.end > head_end {
        return Err("the selection is in the head and the body: a rule matches one of them".into());
    } else {
        head_part(raw, &range)
    };
    let (regex, pattern) = match std::str::from_utf8(picked) {
        Ok(t) if !t.chars().any(char::is_control) => (false, t.to_string()),
        _ => (true, as_regex(picked)),
    };
    Ok(Prefill {
        part,
        header,
        regex,
        pattern,
    })
}

/// The length of the head, its empty line included.
fn head_len(raw: &[u8]) -> usize {
    let at = |sep: &[u8]| raw.windows(sep.len()).position(|w| w == sep);
    let crlf = at(b"\r\n\r\n").map(|i| i + 4);
    let lf = at(b"\n\n").map(|i| i + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => a.min(b),
        (a, b) => a.or(b).unwrap_or(raw.len()),
    }
}

/// The start line, one header's value, or else the head as a whole.
fn head_part(raw: &[u8], range: &Range<usize>) -> (&'static str, String) {
    let start = raw[..range.start]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let end = raw[start..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(raw.len(), |i| start + i);
    let line = raw[start..end]
        .strip_suffix(b"\r")
        .unwrap_or(&raw[start..end]);
    if range.end > start + line.len() || line.starts_with(b":") {
        return ("head", String::new());
    }
    if start == 0 {
        return ("start_line", String::new());
    }
    match line.iter().position(|&b| b == b':') {
        Some(colon) if range.start > start + colon => (
            "header",
            String::from_utf8_lossy(&line[..colon]).trim().to_string(),
        ),
        _ => ("head", String::new()),
    }
}

/// A regex for exactly these bytes, all of it printable.
fn as_regex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\r' => out.push_str("\\r"),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => out.push_str(&format!("\\x{{{:x}}}", c as u32)),
                c => {
                    if c.is_ascii_punctuation() && !"\"'%,/:;<=>@_`!".contains(c) {
                        out.push('\\');
                    }
                    out.push(c);
                }
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("(?-u:\\x{b:02X})"));
        }
    }
    out
}

/// What to insert of a new payload (`OastNewPayload`'s answer).
fn payload_text(v: &serde_json::Value, host: bool) -> Option<String> {
    let url = v["url"].as_str()?;
    if !host {
        return Some(url.to_string());
    }
    if let Some(dns) = v["dns"].as_str() {
        return Some(dns.to_string());
    }
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?;
    // A name that carries the payload's id: without the wildcard form the
    // id is only in the path, and a call to the bare host is nobody's.
    let id = v["id"].as_str().unwrap_or_default();
    (!id.is_empty() && host.contains(id)).then(|| host.to_string())
}

impl App {
    /// Once a frame: what the editors' menus asked for, and the answers.
    pub(super) fn quick_update(&mut self) {
        self.rule_pickup();
        self.oast_pickup();
        self.oast_answers();
    }

    // ---- Intercept queue ------------------------------------------------

    /// The messages the toolbar's two buttons act on: those marked, when
    /// that is more than one, else every one listed.
    fn held_listed(&self) -> (Vec<u64>, bool) {
        let marked = &self.quick.held_marked;
        let some = marked.len() > 1;
        let ids = self.queue.items.iter().map(|i| i.id);
        (
            ids.filter(|id| !some || marked.contains(id)).collect(),
            some,
        )
    }

    pub(super) fn queue_buttons(&mut self, ui: &mut egui::Ui) {
        let (ids, some) = self.held_listed();
        let which = if some {
            format!("{} marked", ids.len())
        } else {
            "all".to_string()
        };
        for (verb, drop, color, tip) in [
            (
                "Forward",
                false,
                GREEN,
                "As they were received; the message you edited goes out with its edits.",
            ),
            ("Drop", true, RED, "They never reach their destination."),
        ] {
            let action = if drop {
                "queue.drop-all"
            } else {
                "queue.forward-all"
            };
            let b = egui::Button::new(RichText::new(format!("{verb} {which}")).color(color));
            let tip = format!("{tip} Ctrl+click or Shift+click in the queue marks several.");
            if ui
                .add_enabled(!ids.is_empty(), b)
                .on_hover_text(self.keymap.tip(&tip, action))
                .clicked()
            {
                self.release_held(ids.clone(), drop);
            }
        }
    }

    /// Every held message, whatever is marked (the shortcuts' actions).
    pub(super) fn release_listed(&mut self, drop: bool) {
        let ids: Vec<u64> = self.queue.items.iter().map(|i| i.id).collect();
        self.release_held(ids, drop);
    }

    /// Forward or drop these. Only what was listed goes, so a message that
    /// arrives meanwhile is never dropped unseen.
    pub(super) fn release_held(&mut self, mut ids: Vec<u64>, drop: bool) {
        let mut edited = false;
        if !drop
            && let Some(sel) = self.held_selected
            && ids.contains(&sel)
            && self.held_item.is_some()
            && self.held_editor.is_modified()
        {
            ids.retain(|&id| id != sel);
            edited = true;
            self.forward_selected(true);
        }
        if ids.is_empty() {
            return;
        }
        self.quick.leaving.extend(&ids);
        self.quick.edited_too = edited;
        self.backend.release_held(ids, drop);
    }

    pub(super) fn released_many(&mut self, released: usize, gone: usize, drop: bool) {
        self.quick.leaving.clear();
        let verb = if drop { "dropped" } else { "forwarded" };
        let gone = match gone {
            0 => String::new(),
            n => format!(" ({n} had left the queue already)"),
        };
        let edited = match std::mem::take(&mut self.quick.edited_too) {
            true => " and the edited one",
            false => "",
        };
        self.log
            .info(format!("{verb} {released} held messages{edited}{gone}"));
    }

    /// A click on a message in the queue, or a key that moved to it.
    pub(super) fn pick_held(&mut self, ui: &egui::Ui, id: u64) {
        let (toggle, range) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        let order: Vec<u64> = self.queue.items.iter().map(|i| i.id).collect();
        let marked = &mut self.quick.held_marked;
        if marked.is_empty() {
            marked.extend(self.held_selected);
        }
        mark_rows(marked, &order, self.held_selected, id, toggle, range);
        // Marking more keeps the message on view, with what was typed.
        if !(toggle || range) && self.held_selected != Some(id) {
            self.select_held(id);
        }
    }

    pub(super) fn held_asked(&mut self, ask: HeldAsk) {
        match ask {
            HeldAsk::Skip(what) => self.backend.skip_intercept(what),
            HeldAsk::HoldResponse(id) if self.held_loaded(id) => self.forward_and_hold_response(),
            HeldAsk::HoldResponse(id) => {
                self.backend.forward_with(pb::ForwardInterceptedRequest {
                    id,
                    hold_response: true,
                    ..Default::default()
                });
            }
            HeldAsk::Release(id, drop) => {
                let marked = &self.quick.held_marked;
                let ids = match marked.contains(&id) {
                    true => marked.iter().copied().collect(),
                    false => vec![id],
                };
                self.release_held(ids, drop);
            }
        }
    }

    // ---- Replay from the clipboard --------------------------------------

    pub(super) fn replay_paste(&mut self) {
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(t) if !t.trim().is_empty() => self.backend.create_replay_text(t),
            Ok(_) | Err(arboard::Error::ContentNotAvailable) => {
                self.log
                    .info("the clipboard has no text: copy a URL or a curl command first");
            }
            Err(e) => self.log.info(format!("the clipboard cannot be read: {e}")),
        }
    }

    pub(super) fn replay_created(&mut self, s: pb::ReplaySession) {
        self.log.info(format!("replay session {} created", s.name));
        self.view = View::Replay;
        self.select_session(s.id);
        self.backend.list_replay();
    }

    // ---- Match and replace from a selection -----------------------------

    fn rule_pickup(&mut self) {
        let held = self.held_item.as_ref();
        let held_ws = held.is_some_and(|i| i.websocket);
        let held_back = held.is_some_and(|i| {
            i.direction == "response" || (i.websocket && i.direction != "to_server")
        });
        let selected = self.selected_flow;
        let fuzzed = self.fuzzer.flow.as_ref().map(|f| f.id);
        let past = self.replay_sends.flow();
        // Each editor, whether it shows a response, and the stored flow to
        // try the rule on.
        let editors = [
            (&mut self.flow_view.req.view, false, selected),
            (&mut self.flow_view.resp.view, true, selected),
            (&mut self.fuzzer.flow_view.req.view, false, fuzzed),
            (&mut self.fuzzer.flow_view.resp.view, true, fuzzed),
            (&mut self.replay_sends.view, false, past),
            (&mut self.response_view, true, self.response_shown),
            (&mut self.replay_editor, false, None),
        ];
        let mut open = None;
        for (e, response, flow) in editors {
            if let Some(range) = e.take_rule() {
                match prefill(e.bytes(), range, false) {
                    Ok(p) => open = Some((p, response, flow, false)),
                    Err(why) => e.fail(why),
                }
            }
        }
        if let Some(range) = self.held_editor.take_rule() {
            match prefill(self.held_editor.bytes(), range, held_ws) {
                Ok(p) => open = Some((p, held_back, None, held_ws)),
                Err(why) => self.held_editor.fail(why),
            }
        }
        let Some((p, response, flow, ws)) = open else {
            return;
        };
        self.rule_dialog = Some(RuleDialog::for_selection(
            ws, response, p.part, p.header, p.regex, p.pattern, flow,
        ));
    }

    // ---- OAST payload at the cursor -------------------------------------

    fn oast_pickup(&mut self) {
        let held = self.held_selected.map(Target::Held);
        let replay = self.replay_selected.map(Target::Replay);
        let attack = self.fuzzer.cur().id;
        let asks = [
            (self.held_editor.take_oast(), held),
            (self.replay_editor.take_oast(), replay),
            (
                self.fuzzer.cur_mut().editor.take_oast(),
                Some(Target::Attack(attack)),
            ),
        ];
        for (ask, to) in asks {
            let (Some(ask), Some(to)) = (ask, to) else {
                continue;
            };
            // Where it went, so that a callback says what it answers.
            let label = match to {
                Target::Held(id) => match &self.held_item {
                    Some(i) => format!("Intercept: {} {}", i.method, i.host),
                    None => format!("Intercept: #{id}"),
                },
                Target::Replay(id) => {
                    let s = self.sessions.iter().find(|s| s.id == id);
                    format!("Replay: {}", s.map_or("session", |s| s.name.as_str()))
                }
                Target::Attack(_) => format!("Intruder: {}", self.fuzzer.cur().name),
            };
            let rx = self.backend.oast_mint(pb::OastNewPayloadRequest {
                label: Some(label),
                ..Default::default()
            });
            self.quick.oast.push(Mint { to, ask, rx });
        }
    }

    fn oast_answers(&mut self) {
        let mut done = Vec::new();
        self.quick.oast.retain(|m| {
            let r = match m.rx.try_recv() {
                Ok(r) => r,
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => Err("the call was dropped".into()),
            };
            done.push((m.to, m.ask.clone(), r));
            false
        });
        for (to, ask, answer) in done {
            // The Collaborator lists the new payload when it is opened.
            self.collab.reload();
            let editor = match to {
                Target::Held(id) => (self.held_selected == Some(id) && self.held_item.is_some())
                    .then_some(&mut self.held_editor),
                Target::Replay(id) => {
                    (self.replay_selected == Some(id)).then_some(&mut self.replay_editor)
                }
                Target::Attack(id) => self.fuzzer.editor_of(id),
            };
            let text = answer.and_then(|v| {
                payload_text(&v, ask.host).ok_or_else(|| {
                    let url = v["url"].as_str().unwrap_or_default();
                    format!(
                        "your OAST provider has no host name per payload (no DNS zone or wildcard \
                         name); insert it as a URL instead: {url}"
                    )
                })
            });
            match (editor, text) {
                (Some(e), Ok(text)) if e.generation() == ask.generation => {
                    let replay = matches!(to, Target::Replay(_));
                    if replay {
                        // ◀ Back returns to the request without it.
                        self.replay_versions.snapshot(e.bytes());
                    }
                    e.replace(ask.range, text.as_bytes());
                    if replay {
                        self.replay_versions.snapshot(e.bytes());
                    }
                }
                (Some(e), Ok(text)) => e.fail(format!(
                    "the message changed meanwhile, so the payload was not inserted: {text}"
                )),
                (Some(e), Err(why)) => e.fail(format!("OAST payload: {why}")),
                (None, Ok(text)) => self.log.info(format!(
                    "OAST payload {text} was not inserted: its message is no longer open"
                )),
                (None, Err(why)) => self.log.info(format!("OAST payload: {why}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = b"POST /a?x=1 HTTP/1.1\r\nHost: a.test\r\nCookie: s=abc\r\n\r\nuser=bob";

    fn of(raw: &[u8], what: &[u8]) -> Result<Prefill, String> {
        let at = raw.windows(what.len()).position(|w| w == what).unwrap();
        prefill(raw, at..at + what.len(), false)
    }

    #[test]
    fn a_rule_starts_in_the_part_that_was_selected() {
        let part = |what: &[u8]| {
            let p = of(REQ, what).unwrap();
            (p.part, p.header)
        };
        assert_eq!(part(b"x=1"), ("start_line", String::new()));
        assert_eq!(part(b"abc"), ("header", "Cookie".into()));
        assert_eq!(part(b"bob"), ("body", String::new()));
        // A name, or more than one line: no single header's value.
        assert_eq!(part(b"Cookie"), ("head", String::new()));
        assert_eq!(part(b"a.test\r\nCook"), ("head", String::new()));
        assert!(of(REQ, b"abc\r\n\r\nuser").is_err());
        let h2 = b":method: GET\r\n:path: /a\r\nx: y\r\n\r\n";
        assert_eq!(of(h2, b"/a").unwrap().part, "head");
        assert_eq!(of(h2, b"y").unwrap().header, "x");
        // A WebSocket message has no head.
        assert_eq!(prefill(b"a: b", 0..1, true).unwrap().part, "body");
    }

    #[test]
    fn text_is_matched_as_it_is_and_other_bytes_by_a_regex() {
        let p = of(b"\n\na.b(c)", b"a.b(c)").unwrap();
        assert_eq!((p.regex, p.pattern.as_str()), (false, "a.b(c)"));
        let raw = b"\n\n{\"a\": [1.5]}\r\n\t\x00\xff\xc3\xa9 $ #&~-";
        let p = prefill(raw, 2..raw.len(), false).unwrap();
        assert!(p.regex && !p.pattern.chars().any(char::is_control));
        let re = regex::bytes::Regex::new(&p.pattern).expect(&p.pattern);
        assert_eq!(re.find(raw).map(|m| m.range()), Some(2..raw.len()));
    }

    #[test]
    fn a_host_name_is_inserted_only_when_it_carries_the_payload() {
        let v = serde_json::json!({"id": "ab12", "url": "http://ab12.o.test:81/ab12"});
        let url = Some("http://ab12.o.test:81/ab12".to_string());
        assert_eq!(payload_text(&v, false), url);
        assert_eq!(payload_text(&v, true), Some("ab12.o.test:81".into()));
        let v = serde_json::json!({"id": "ab12", "url": "http://127.0.0.1:81/ab12"});
        assert_eq!(payload_text(&v, true), None);
        let v = serde_json::json!({"id": "a", "url": "http://o.test/a", "dns": "a.o.test"});
        assert_eq!(payload_text(&v, true), Some("a.o.test".into()));
    }

    #[test]
    fn marks_and_leaving_messages_follow_the_queue() {
        let mut q = InterceptQueue::default();
        for id in 1..=4 {
            q.items.push(pb::InterceptedItem {
                id,
                ..Default::default()
            });
        }
        let mut k = Quick::default();
        assert!(k.is_marked(2, Some(2)) && !k.is_marked(1, Some(2)));
        k.held_marked = BTreeSet::from([2, 3]);
        assert!(k.is_marked(3, Some(2)) && !k.is_marked(4, Some(4)));
        k.leaving = BTreeSet::from([2, 3]);
        q.on_released(2);
        assert_eq!(k.on_released(&q, 2), Some(4), "3 is about to leave too");
        assert_eq!(k.held_marked, BTreeSet::from([3]));
    }
}
