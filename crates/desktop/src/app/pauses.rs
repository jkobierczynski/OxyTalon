//! The Browser view's **Pauses**: stop pages of the linked browser before a
//! chosen request leaves or at a place in their code, read what the code
//! holds there, and let them go on (`ListPagePauses`, `SetPagePause`,
//! `GetPausedValues`). The places are set here, or beside what sent a
//! request. Values are asked for one call at a time and kept nowhere: they
//! are forgotten when the page goes on or the section is left.

use std::time::{Duration, Instant};

use egui::{RichText, Sense};
use oxytalon_model::pause::{PageStop, PauseOn, PausePoint, StopCall, Variable};
use serde::Deserialize;
use serde_json::{Value, json};

use super::browser::{Answer, Section, answer, draw_cells, row_h};
use super::history::short_code;
use super::page_state::{HOVER, one_line, wide};
use super::{AMBER, App, RED, View};
use crate::client::ConnState;
use crate::panes::z;

/// Between two questions while a page may stop.
const EVERY: Duration = Duration::from_secs(1);
const COLS: [(&str, f32); 4] = [
    ("Name", 180.0),
    ("Type", 110.0),
    ("Where", 110.0),
    ("Value", 760.0),
];
const VALUE: usize = 3;

/// A page that stands still, in one of the linked browsers.
#[derive(Debug, Clone, PartialEq, Deserialize)]
struct Stop {
    browser: u32,
    #[serde(flatten)]
    stop: PageStop,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Reply {
    browsers: Vec<u32>,
    points: Vec<PausePoint>,
    stops: Vec<Stop>,
    notes: Vec<String>,
}

/// Browser, stop, and which of its calls.
type CallKey = (u32, u32, usize);

/// What one call holds.
struct Values {
    of: CallKey,
    asked: Option<Answer>,
    got: Option<Result<Vec<Variable>, String>>,
}

#[derive(Default)]
pub(super) struct PauseUi {
    got: Option<Reply>,
    /// Part of the address to stop at, as typed.
    contains: String,
    /// Browser and stop picked among several.
    picked: Option<(u32, u32)>,
    frame: usize,
    values: Option<Values>,
    asked: Option<Answer>,
    asked_at: Option<Instant>,
    changing: Option<Answer>,
    /// Of the last change; the other of the last look.
    refused: Option<String>,
    error: Option<String>,
}

impl PauseUi {
    fn stops(&self) -> &[Stop] {
        self.got.as_ref().map_or(&[], |g| &g.stops)
    }

    /// Pages that stand still.
    pub(super) fn stopped(&self) -> usize {
        self.stops().len()
    }

    /// A page stands still, or may do so any moment.
    fn waiting(&self) -> bool {
        let some = |g: &Reply| !g.points.is_empty() || !g.stops.is_empty();
        self.changing.is_some() || self.got.as_ref().is_some_and(some)
    }

    /// The stop on view: the one picked while it lasts, else the first.
    fn current(&self) -> Option<&Stop> {
        let key = |s: &&Stop| Some((s.browser, s.stop.stop)) == self.picked;
        let stops = self.stops();
        stops.iter().find(key).or(stops.first())
    }

    fn call(&self) -> Option<(CallKey, &StopCall)> {
        let s = self.current()?;
        let call = s.stop.calls.get(self.frame)?;
        Some(((s.browser, s.stop.stop, self.frame), call))
    }

    /// Whether a page stands still that did not before.
    fn on_reply(&mut self, got: Result<Value, String>) -> Result<bool, String> {
        let new: Reply = serde_json::from_value(got?)
            .map_err(|e| format!("the answer could not be read: {e}"))?;
        let key = |s: &Stop| (s.browser, s.stop.stop);
        let before: Vec<(u32, u32)> = self.stops().iter().map(key).collect();
        let shown = self.current().map(key);
        let fresh = new.stops.iter().any(|s| !before.contains(&key(s)));
        self.got = Some(new);
        self.error = None;
        let now = self.current().map(key);
        if now != shown {
            self.frame = 0;
            self.values = None;
        }
        self.picked = now;
        Ok(fresh)
    }

    /// Values go when the section is left; where pages stop is kept.
    fn forget_values(&mut self) {
        self.values = None;
    }
}

/// How long it stands still.
fn since(ms: i64) -> String {
    let s = ((crate::state::now_ms() - ms) / 1000).max(0);
    match s {
        0..60 => format!("{s} s"),
        _ => format!("{} min {} s", s / 60, s % 60),
    }
}

/// What a page waits before, without the query of a long address.
fn before(s: &PageStop) -> String {
    match (&s.at.on, s.request.split(['?', '#']).next()) {
        (PauseOn::Request { .. }, Some(url)) if !url.is_empty() => {
            format!("before its request to {url}")
        }
        (on, _) => format!("at {on}"),
    }
}

fn cells(v: &Variable) -> [String; 4] {
    [
        v.name.clone(),
        v.kind.clone(),
        v.scope.clone(),
        one_line(&v.value),
    ]
}

/// The values, with what was asked for of one: its text to copy, or to
/// decode.
enum Do {
    Copy(String),
    Decode(String),
}

fn table(ui: &mut egui::Ui, list: &[Variable]) -> Option<Do> {
    let mut act = None;
    let font = crate::fonts::code(12.5);
    let color = ui.visuals().text_color();
    let hover_bg = ui.visuals().widgets.hovered.weak_bg_fill;
    let keep = crate::panes::rows(ui, "browser-paused-values", row_h());
    let area = keep.area(
        egui::ScrollArea::vertical()
            .id_salt("browser-paused-rows")
            .auto_shrink(false),
    );
    let shown = area.show_rows(ui, row_h(), list.len(), |ui, range| {
        for v in &list[range] {
            let size = egui::vec2(ui.available_width(), row_h());
            let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
            if resp.hovered() {
                ui.painter().rect_filled(rect, 2.0, hover_bg);
            }
            let cells = cells(v);
            let text = cells.each_ref().map(String::as_str);
            let under = draw_cells(ui, rect, &COLS, &text, &font, |_| color, resp.hover_pos());
            resp.context_menu(|ui| {
                for (label, make) in [
                    ("Copy value", Do::Copy as fn(String) -> Do),
                    ("Send to Decoder", Do::Decode),
                ] {
                    if ui.button(label).clicked() {
                        act = Some(make(v.value.clone()));
                        ui.close();
                    }
                }
            });
            let Some(i) = under.filter(|i| !cells[*i].is_empty()) else {
                continue;
            };
            resp.on_hover_ui(|ui| {
                ui.set_max_width(z(600.0));
                if i != VALUE {
                    ui.label(&cells[i]);
                    return;
                }
                let start: String = v.value.chars().take(HOVER).collect();
                let more = v.cut || start.len() < v.value.len();
                ui.label(RichText::new(start).font(crate::fonts::code(12.5)));
                if more {
                    ui.label("… only the start is shown");
                }
            });
        }
    });
    keep.shown(ui, shown.state.clamped_offset().y);
    act
}

impl App {
    /// Ask while a page may stop, whichever view is shown, so that the tab
    /// can say that one stands still.
    pub(super) fn pauses_tick(&mut self, ctx: &egui::Context) {
        let shown = self.view == View::Browser && self.live.section == Section::Pauses;
        let p = &mut self.pauses;
        let mut fresh = false;
        if let Some(got) = answer(&mut p.changing) {
            // An answer from before the change is no longer true.
            p.asked = None;
            p.refused = None;
            match p.on_reply(got) {
                Ok(new) => fresh |= new,
                Err(e) => p.refused = Some(e),
            }
        }
        if let Some(got) = answer(&mut p.asked) {
            match p.on_reply(got) {
                Ok(new) => fresh |= new,
                Err(e) => {
                    p.got = None;
                    p.values = None;
                    p.error = Some(e);
                }
            }
        }
        // The tab of a page that just stopped opens where it is shown.
        if fresh && self.view != View::Browser {
            self.live.section = Section::Pauses;
        }
        if !shown {
            p.forget_values();
        }
        if self.conn != ConnState::Connected || !(shown || p.waiting()) || p.asked.is_some() {
            return;
        }
        let left = p.asked_at.and_then(|at| EVERY.checked_sub(at.elapsed()));
        match left.filter(|l| !l.is_zero()) {
            Some(left) => ctx.request_repaint_after(left),
            None => {
                p.asked_at = Some(Instant::now());
                p.asked = Some(self.backend.page_pauses());
            }
        }
    }

    fn pause_change(&mut self, req: Value) {
        self.pauses.refused = None;
        self.pauses.changing = Some(self.backend.set_page_pause(req));
    }

    /// Stop a page at `req`'s place, and show where pages stop.
    pub(super) fn pause_at(&mut self, req: Value) {
        self.view = View::Browser;
        self.live.section = Section::Pauses;
        self.pause_change(req);
    }

    pub(super) fn pauses_view(&mut self, ui: &mut egui::Ui) {
        self.pauses_bar(ui);
        for e in [&self.pauses.refused, &self.pauses.error]
            .into_iter()
            .flatten()
        {
            ui.label(RichText::new(e).color(RED));
        }
        for n in self.pauses.got.iter().flat_map(|g| &g.notes) {
            ui.label(RichText::new(n).color(AMBER));
        }
        // Above the places, so that Continue stays where it is when one is added.
        self.pause_stop(ui);
        self.pause_points(ui);
        ui.separator();
        if self.pauses.current().is_none() {
            self.pauses_empty(ui);
            return;
        }
        crate::panes::Pane::top("browser-paused-calls")
            .resizable(true)
            .default_size(ui.available_height() * 0.35)
            .min_size(z(60.0))
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.pause_calls(ui);
            });
        crate::panes::rest(ui, "browser-paused-calls", true, |ui| {
            self.pause_values(ui);
        });
    }

    fn pauses_bar(&mut self, ui: &mut egui::Ui) {
        let mut go = false;
        ui.horizontal_wrapped(|ui| {
            self.open_browser_button(ui);
            ui.separator();
            ui.label("Pause before a request with");
            let field = ui
                .add(
                    egui::TextEdit::singleline(&mut self.pauses.contains)
                        .hint_text("/api/orders")
                        .desired_width(z(220.0)),
                )
                .on_hover_text("Any part of the address. Empty: any request");
            ui.label("in its address");
            go = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            go |= ui
                .button("Pause")
                .on_hover_text(
                    "The next time a page's script is about to send one, the page stands still and nothing \
                     is sent until you continue",
                )
                .clicked();
        });
        if go {
            let contains = self.pauses.contains.trim();
            let at = PauseOn::Request {
                contains: contains.into(),
            };
            self.pause_change(json!({ "do": "pause", "at": at }));
        }
    }

    /// Where pages stop.
    fn pause_points(&mut self, ui: &mut egui::Ui) {
        let points = self.pauses.got.as_ref().map_or(&[][..], |g| &g.points);
        let mut change = None;
        egui::ScrollArea::vertical()
            .id_salt("browser-pause-points")
            .max_height(z(120.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for p in points {
                    ui.horizontal(|ui| {
                        if ui.button("Remove").clicked() {
                            change = Some(json!({ "do": "unpause", "point": p.point }));
                        }
                        if p.keep {
                            ui.label("Each time:");
                        } else {
                            if ui
                                .button("Each time")
                                .on_hover_text("Stop there until you remove it, not only once")
                                .clicked()
                            {
                                change = Some(json!({ "do": "pause", "at": p.on, "keep": true }));
                            }
                            ui.label("Next time:");
                        }
                        let full = p.on.to_string();
                        let shown = match &p.on {
                            PauseOn::Code { .. } => short_code(&full),
                            PauseOn::Request { .. } => full.clone(),
                        };
                        ui.add(egui::Label::new(shown).truncate())
                            .on_hover_text(full);
                    });
                }
            });
        if let Some(change) = change {
            self.pause_change(change);
        }
    }

    fn pauses_empty(&self, ui: &mut egui::Ui) {
        let Some(got) = &self.pauses.got else {
            return;
        };
        ui.label(match (got.browsers.is_empty(), got.points.is_empty()) {
            (true, _) => "No linked browser is open.",
            (false, true) => "Pages are not paused anywhere.",
            (false, false) => "No page stands still yet. Use the site until it gets there.",
        });
        ui.label(
            RichText::new(
                "A page stops before the request leaves, so you can read what its code is about to send, before it \
                 is signed or encrypted, and the key it does that with. Beside \"Sent by\" in History you can pause \
                 at the exact call that sent a request. Values are not saved in the project, and agents cannot \
                 read them.",
            )
            .weak(),
        );
    }

    /// Which page stands still, and Continue.
    fn pause_stop(&mut self, ui: &mut egui::Ui) {
        let p = &self.pauses;
        let Some(s) = p.current() else { return };
        let many = p.got.as_ref().is_some_and(|g| g.browsers.len() > 1);
        let name = |s: &Stop| match many {
            true => format!("Browser {}, tab {}", s.browser, s.stop.tab),
            false => format!("Tab {}", s.stop.tab),
        };
        let mut pick = None;
        let mut change = None;
        ui.horizontal_wrapped(|ui| {
            if p.stops().len() > 1 {
                for other in p.stops() {
                    let here = (other.browser, other.stop.stop) == (s.browser, s.stop.stop);
                    if ui.selectable_label(here, name(other)).clicked() {
                        pick = Some((other.browser, other.stop.stop));
                    }
                }
                ui.separator();
            }
            let go = ui.add_enabled(p.changing.is_none(), egui::Button::new("▶ Continue"));
            if go.on_hover_text("Let the page go on").clicked() {
                change =
                    Some(json!({ "do": "continue", "browser": s.browser, "stop": s.stop.stop }));
            }
            let text = format!("{} is paused {}", name(s), before(&s.stop));
            ui.label(RichText::new(text).color(AMBER).strong())
                .on_hover_text(&s.stop.request);
            ui.label(RichText::new(since(s.stop.since_ms)).weak());
        });
        if pick.is_some() && pick != p.picked {
            self.pauses.picked = pick;
            self.pauses.frame = 0;
            self.pauses.values = None;
        }
        if let Some(change) = change {
            self.pause_change(change);
        }
    }

    fn pause_calls(&mut self, ui: &mut egui::Ui) {
        let p = &mut self.pauses;
        let Some(calls) = p.current().map(|s| s.stop.calls.clone()) else {
            return;
        };
        let nav = crate::nav::ListNav::begin(ui, 0..calls.len(), Some(p.frame));
        let mut frame = nav.pick.unwrap_or(p.frame);
        egui::ScrollArea::vertical()
            .id_salt("browser-paused-list")
            .auto_shrink(false)
            .show(ui, |ui| {
                for (i, c) in calls.iter().enumerate() {
                    if let Some(after) = &c.frame.after {
                        ui.label(RichText::new(format!("— {after} —")).weak().small());
                    }
                    let full = c.frame.to_string();
                    let mut text = RichText::new(short_code(&full));
                    if !c.readable {
                        text = text.weak();
                    }
                    let r = ui
                        .selectable_label(frame == i, text)
                        .on_hover_text(match c.readable {
                            true => full,
                            false => {
                                format!("{full}\nFinished before the pause: its values are gone")
                            }
                        });
                    nav.row(i, &r);
                    if r.clicked() {
                        frame = i;
                    }
                }
            });
        p.frame = frame;
    }

    /// What the chosen call holds.
    fn pause_values(&mut self, ui: &mut egui::Ui) {
        let p = &mut self.pauses;
        let Some((of, call)) = p.call() else { return };
        let call = call.clone();
        let mut change = None;
        ui.horizontal_wrapped(|ui| {
            ui.strong(match call.frame.function.as_str() {
                "" => "Values here".to_string(),
                name => format!("Values in {name}"),
            });
            if call.start_line > 0
                && ui
                    .button("Pause next time at the start of this function")
                    .on_hover_text("To see what it was given, before it does anything with it")
                    .clicked()
            {
                let at = PauseOn::Code {
                    url: call.frame.url.clone(),
                    line: call.start_line,
                    column: call.start_column,
                };
                change = Some(json!({ "do": "pause", "at": at }));
            }
        });
        if !call.readable {
            let text = "This call finished before the pause, so its values are gone. Pause at the start of the \
                        function, or at this call beside \"Sent by\" in History, to read them next time.";
            ui.label(RichText::new(text).weak());
        } else {
            if p.values.as_ref().is_none_or(|v| v.of != of) {
                let (browser, stop, frame) = of;
                let req = json!({ "browser": browser, "stop": stop, "frame": frame });
                p.values = Some(Values {
                    of,
                    asked: Some(self.backend.paused_values(req)),
                    got: None,
                });
            }
            let act = p.values.as_mut().and_then(|v| v.show(ui));
            match act {
                Some(Do::Copy(text)) => ui.ctx().copy_text(text),
                Some(Do::Decode(text)) => {
                    self.decoder.load(text.into_bytes(), None);
                    self.view = View::Decoder;
                }
                None => {}
            }
        }
        if let Some(change) = change {
            self.pause_change(change);
        }
    }
}

impl Values {
    fn show(&mut self, ui: &mut egui::Ui) -> Option<Do> {
        if let Some(got) = answer(&mut self.asked) {
            self.got = Some(got.and_then(|mut v| {
                serde_json::from_value(v["variables"].take())
                    .map_err(|_| "the values could not be read".to_string())
            }));
        }
        match &self.got {
            None => {
                ui.weak("Asking the browser…");
            }
            Some(Err(e)) => {
                ui.colored_label(AMBER, e);
            }
            Some(Ok(list)) if list.is_empty() => {
                ui.weak("This call holds no values of its own.");
            }
            Some(Ok(list)) => {
                let mut act = None;
                wide(ui, "browser-paused-wide", &COLS, |ui| {
                    act = table(ui, list);
                });
                return act;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stop(n: u32, request: &str) -> Value {
        json!({
            "browser": 1, "stop": n, "tab": 2, "since_ms": 5, "request": request,
            "at": { "point": 1, "on": "request", "contains": "/api", "keep": false, "text": "x" },
            "calls": [
                { "function": "send", "url": "https://a.test/a.js", "line": 3, "column": 7, "readable": true,
                  "start_line": 2, "start_column": 1 },
                { "function": "", "url": "https://a.test/a.js", "line": 9, "column": 1, "readable": false },
            ],
        })
    }

    fn reply(stops: &[Value]) -> Value {
        json!({ "browsers": [1], "points": [], "stops": stops, "notes": [] })
    }

    #[test]
    fn a_stop_is_told_once_and_its_values_go_with_it() {
        let mut p = PauseUi::default();
        assert!(!p.waiting());
        let point =
            json!({ "point": 1, "on": "request", "contains": "/api", "keep": false, "text": "x" });
        let mut waiting = reply(&[]);
        waiting["points"] = json!([point]);
        assert_eq!(p.on_reply(Ok(waiting)), Ok(false));
        assert!(p.waiting() && p.call().is_none());
        assert_eq!(p.on_reply(Ok(reply(&[stop(1, "")]))), Ok(true));
        assert_eq!(p.on_reply(Ok(reply(&[stop(1, "")]))), Ok(false));
        assert_eq!((p.stopped(), p.waiting()), (1, true));
        p.frame = 1;
        p.values = Some(Values {
            of: (1, 1, 1),
            asked: None,
            got: Some(Ok(vec![Variable::default()])),
        });
        // Another page stops too: what is on view stays.
        let two = reply(&[stop(1, ""), stop(2, "")]);
        assert_eq!(p.on_reply(Ok(two)), Ok(true));
        assert_eq!(p.call().unwrap().0, (1, 1, 1));
        assert!(p.values.is_some());
        // It went on: the other one, from its newest call.
        assert_eq!(p.on_reply(Ok(reply(&[stop(2, "")]))), Ok(false));
        assert_eq!(p.call().unwrap().0, (1, 2, 0));
        assert!(p.values.is_none());
        assert!(p.on_reply(Err("gone".into())).is_err());
        assert!(p.on_reply(Ok(json!({ "stops": 3 }))).is_err());
    }

    #[test]
    fn a_stop_says_before_what_it_is() {
        let of = |v: Value| before(&serde_json::from_value::<Stop>(v).unwrap().stop);
        assert_eq!(
            of(stop(1, "https://a.test/api/x?token=1")),
            "before its request to https://a.test/api/x"
        );
        assert_eq!(of(stop(1, "")), "at request with /api in its address");
        let mut code = stop(1, "");
        code["at"] = json!({ "point": 1, "on": "code", "url": "https://a.test/a.js", "line": 4, "column": 2 });
        assert_eq!(of(code), "at https://a.test/a.js:4:2");
    }

    #[test]
    fn a_value_takes_one_line() {
        let v = Variable {
            name: "body".into(),
            value: "a\nb".into(),
            kind: "string".into(),
            scope: "local".into(),
            cut: false,
        };
        assert_eq!(cells(&v), ["body", "string", "local", "a b"]);
    }
}
