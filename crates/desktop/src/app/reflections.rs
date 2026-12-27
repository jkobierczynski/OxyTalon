//! Reflections in Replay: the response marks where the request's values
//! come back, and a line above it names them. The daemon finds them
//! (`FlowReflections`); a mark is only drawn where the bytes on view are
//! the ones it found.

use std::ops::Range;
use std::sync::mpsc::{Receiver, TryRecvError};

use eframe::egui::{self, Color32, RichText};
use oxytalon_model::text::visible_line;
use serde_json::Value;

use super::{AMBER, App};

/// Came back with special characters as they were sent.
const RAW: Color32 = Color32::from_rgba_premultiplied(120, 26, 20, 110);
/// Came back escaped, or with nothing to escape.
const PLAIN: Color32 = Color32::from_rgba_premultiplied(16, 58, 104, 100);
/// Values shown as buttons; the others are in a menu.
const CHIPS: usize = 8;

/// The reflections of the response on view.
#[derive(Default)]
pub(super) struct Shown {
    /// The flow and the generation of the bytes these are for.
    key: Option<(i64, u64)>,
    pending: Option<Receiver<Result<Value, String>>>,
    found: Option<Found>,
    error: Option<String>,
}

#[derive(Debug, Default, PartialEq)]
struct Found {
    values: Vec<Reflected>,
    notes: Vec<String>,
    /// Places in a body that is shown as it was sent: compressed, or cut.
    hidden: usize,
}

/// One value that came back.
#[derive(Debug, Default, PartialEq)]
struct Reflected {
    from: String,
    value: String,
    /// Special characters that came back unescaped, all places together.
    unescaped: String,
    escaped: Vec<String>,
    /// Whether some place can end the markup or string it is in.
    live: bool,
    /// The places in the bytes on view, and whether each is such a place.
    places: Vec<(Range<usize>, bool)>,
    count: usize,
    more: bool,
    /// The place a click selected last.
    at: Option<usize>,
}

fn strings(v: &Value) -> Vec<String> {
    let s = v.as_array().into_iter().flatten();
    s.filter_map(Value::as_str).map(str::to_string).collect()
}

/// Whether a place that came back so can end the markup or string it is in:
/// not when it was escaped and only characters such as `/` were let through.
fn is_live(unescaped: &str, escaped: &[String]) -> bool {
    match escaped {
        [] => !unescaped.is_empty(),
        _ => unescaped.contains(['<', '>', '"', '\'', '`']),
    }
}

/// Read the reply against the bytes on view (head and body).
fn read(v: &Value, view: &[u8]) -> Found {
    let head = head_end(view);
    let mut out = Found {
        notes: strings(&v["notes"]),
        ..Default::default()
    };
    for r in v["reflections"].as_array().into_iter().flatten() {
        let mut one = Reflected {
            from: strings(&r["from"]).join(", "),
            value: r["value"].as_str().unwrap_or_default().to_string(),
            more: r["more"] == true,
            ..Default::default()
        };
        for p in r["places"].as_array().into_iter().flatten() {
            one.count += 1;
            let raw = p["unescaped"].as_str().unwrap_or_default();
            for c in raw.chars() {
                if !one.unescaped.contains(c) {
                    one.unescaped.push(c);
                }
            }
            let escaped = strings(&p["escaped"]);
            let live = is_live(raw, &escaped);
            one.live |= live;
            for e in escaped {
                if !one.escaped.contains(&e) {
                    one.escaped.push(e);
                }
            }
            let n = |k: &str| p[k].as_u64().and_then(|n| usize::try_from(n).ok());
            let (Some(offset), Some(length)) = (n("offset"), n("length")) else {
                continue;
            };
            let start = match p["part"] == "response.body" {
                true => head.saturating_add(offset),
                false => offset,
            };
            let range = start..start.saturating_add(length);
            let same = view
                .get(range.clone())
                .is_some_and(|b| Some(&*String::from_utf8_lossy(b)) == p["text"].as_str());
            match same {
                true => one.places.push((range, live)),
                false => out.hidden += 1,
            }
        }
        out.values.push(one);
    }
    out
}

/// Where the head of a message ends.
fn head_end(view: &[u8]) -> usize {
    let end = view.windows(4).position(|w| w == b"\r\n\r\n");
    end.map_or(view.len(), |i| i + 4)
}

impl Found {
    fn marks(&self) -> Vec<(Range<usize>, Color32)> {
        let places = self.values.iter().flat_map(|v| &v.places);
        let mut m: Vec<_> = places
            .map(|(r, live)| (r.clone(), if *live { RAW } else { PLAIN }))
            .collect();
        m.sort_by_key(|(r, _)| (r.start, r.end));
        m
    }
}

impl Reflected {
    /// `query:q ×3  <>"`
    fn label(&self) -> String {
        let more = if self.more { "+" } else { "" };
        let mut t = format!("{} ×{}{more}", self.from, self.count);
        if t.chars().count() > 48 {
            let from: String = self.from.chars().take(36).collect();
            t = format!("{from}… ×{}{more}", self.count);
        }
        if !self.unescaped.is_empty() {
            t += &format!("  {}", visible_line(&self.unescaped));
        }
        t
    }

    fn hover(&self) -> String {
        let value: String = self.value.chars().take(200).collect();
        let mut t = format!("{}\n{}", self.from, visible_line(&value));
        if !self.unescaped.is_empty() {
            t += &format!("\nCame back unescaped: {}", visible_line(&self.unescaped));
        }
        if !self.escaped.is_empty() {
            t += &format!("\nEscaped as: {}", self.escaped.join(", "));
        }
        t += match self.places.len() {
            0 => "\nNot in the bytes shown below",
            1 => "\nClick to go to it",
            _ => "\nClick to go to the next place",
        };
        t
    }
}

impl App {
    /// Ask for the reflections of the response on view and mark them; the
    /// line above the response.
    pub(super) fn replay_reflections_ui(&mut self, ui: &mut egui::Ui) {
        let Some(flow) = self.response_shown else {
            return;
        };
        if self.response_view.bytes().is_empty() {
            return;
        }
        let key = (flow, self.response_view.generation());
        let off = self.config.replay_reflections_off;
        if self.reflections.key != Some(key) {
            self.reflections = Shown {
                key: Some(key),
                pending: (!off).then(|| self.backend.flow_reflections(flow)),
                ..Default::default()
            };
        }
        if let Some(rx) = &self.reflections.pending {
            let got = match rx.try_recv() {
                Ok(r) => Some(r),
                Err(TryRecvError::Disconnected) => Some(Err("the call ended".into())),
                Err(TryRecvError::Empty) => None,
            };
            if let Some(got) = got {
                self.reflections.pending = None;
                match got {
                    Ok(v) => {
                        let found = read(&v, self.response_view.bytes());
                        self.response_view.set_marks(found.marks());
                        self.reflections.found = Some(found);
                    }
                    Err(e) => self.reflections.error = Some(e),
                }
            }
        }
        let mut go = None;
        let mut on = !off;
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut on, "Reflections").on_hover_text(
                "Mark where the request's values (parameters, cookies, path, headers) come back \
                 in the response.\nRed: with characters that can end markup or a string. Blue: escaped, or \
                 without any.",
            );
            if let Some(e) = &self.reflections.error {
                ui.label(RichText::new(e).weak());
            }
            let Some(found) = &mut self.reflections.found else {
                return;
            };
            if found.values.is_empty() {
                ui.label(RichText::new("none").weak());
            }
            let mut chip = |ui: &mut egui::Ui, v: &mut Reflected| {
                let mut text = RichText::new(v.label()).monospace();
                if v.live {
                    text = text.color(AMBER);
                }
                if ui.button(text).on_hover_text(v.hover()).clicked() && !v.places.is_empty() {
                    let next = v.at.map_or(0, |i| (i + 1) % v.places.len());
                    v.at = Some(next);
                    go = Some(v.places[next].0.clone());
                }
            };
            let n = found.values.len().min(CHIPS);
            let (first, rest) = found.values.split_at_mut(n);
            for v in first {
                chip(ui, v);
            }
            if !rest.is_empty() {
                ui.menu_button(format!("{} more ▾", rest.len()), |ui| {
                    let high = crate::panes::z(320.0);
                    egui::ScrollArea::vertical()
                        .max_height(high)
                        .show(ui, |ui| {
                            for v in rest {
                                chip(ui, v);
                            }
                        });
                });
            }
            if found.hidden > 0 {
                let t = format!("{} not in the bytes shown", found.hidden);
                ui.label(RichText::new(t).weak()).on_hover_text(
                    "They are further on, or the body is shown compressed: \
                     the session's setting Unpack compressed responses shows it decoded.",
                );
            }
            for n in &found.notes {
                ui.label(RichText::new(n).weak());
            }
        });
        if on == off {
            self.config.replay_reflections_off = !on;
            self.save_config();
            self.reflections = Shown::default();
            self.response_view.set_marks(Vec::new());
        }
        if let Some(r) = go {
            self.response_view.select(r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_escaped_place_is_not_red_for_a_slash() {
        let place = |text: &str, unescaped: &str, escaped: &[&str]| {
            json!({
                "part": "response.head", "offset": 0, "length": text.len(),
                "text": text, "unescaped": unescaped, "escaped": escaped,
            })
        };
        let read_one = |text: &str, unescaped: &str, escaped: &[&str]| {
            let v = json!({ "reflections": [{
                "from": ["query:q"], "value": "x",
                "places": [place(text, unescaped, escaped)],
            }] });
            read(&v, text.as_bytes()).values.remove(0)
        };
        let one = read_one("&lt;/b&gt;", "/", &["html"]);
        assert!(!one.live && !one.places[0].1);
        let one = read_one("&lt;b>", ">", &["html"]);
        assert!(one.live && one.places[0].1);
        // Nothing escaped it: any character that came back counts.
        let one = read_one("a;\"\n", ";\"\n", &[]);
        assert!(one.live);
        assert_eq!(one.label(), "query:q ×1  ;\"\\n");
    }

    #[test]
    fn places_are_marked_only_where_the_bytes_are_the_same() {
        let view = b"HTTP/1.1 200 OK\r\nX: <b>\r\n\r\nhi <b> &lt;b>";
        let v = json!({ "notes": ["cut"], "reflections": [{
            "from": ["query:q", "cookie:c"], "value": "<b>",
            "places": [
                { "part": "response.head", "offset": 20, "length": 3, "text": "<b>", "unescaped": "<>", "escaped": [] },
                { "part": "response.body", "offset": 3, "length": 3, "text": "<b>", "unescaped": "<>", "escaped": [] },
                { "part": "response.body", "offset": 7, "length": 6, "text": "&lt;b>", "unescaped": ">", "escaped": ["html"] },
                { "part": "response.body", "offset": 999, "length": 3, "text": "<b>", "unescaped": "", "escaped": [] },
            ],
        }] });
        let f = read(&v, view);
        assert_eq!(f.hidden, 1);
        let one = &f.values[0];
        let shown: Vec<_> = one.places.iter().map(|(r, _)| &view[r.clone()]).collect();
        assert_eq!(shown, [&b"<b>"[..], b"<b>", b"&lt;b>"]);
        assert_eq!(one.label(), "query:q, cookie:c ×4  <>");
        assert_eq!(f.marks().len(), 3);
        assert!(one.hover().contains("Escaped as: html"));
        // The same reply over a compressed body marks nothing in it.
        let f = read(&v, b"HTTP/1.1 200 OK\r\nX: <b>\r\n\r\n\x1f\x8b\x08");
        assert_eq!((f.values[0].places.len(), f.hidden), (1, 3));
    }
}
