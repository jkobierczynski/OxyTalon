//! The Browser view's **Page state**: what a page open in the linked browser
//! keeps in its storage and cookies, and what it wrote to the console that
//! matters for security (`GetPageState`). It is asked of the browser every
//! few seconds while it is on screen and kept nowhere. Values stay hidden
//! until clicked (`GetPageValue`), and are forgotten when another page is
//! shown or the section is left.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use egui::{RichText, Sense};
use oxytalon_model::page_state::{
    BrowserTab, CookieFlags, PageState, StateArea, StateEntry, StateKey, StateValue,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::browser::{Answer, Section, answer, draw_cells, row_h};
use super::history::short_code;
use super::{AMBER, App, RED, View};
use crate::client::ConnState;
use crate::panes::z;

/// Between two questions while the section is shown.
const EVERY: Duration = Duration::from_secs(2);
/// Characters of a value shown when the pointer rests on it.
pub(super) const HOVER: usize = 2000;
const ENTRY_COLS: [(&str, f32); 4] = [
    ("Where", 230.0),
    ("Name", 230.0),
    ("Cookie", 290.0),
    ("Value", 360.0),
];
const VALUE: usize = 3;
const CONSOLE_COLS: [(&str, f32); 4] = [
    ("Time", 76.0),
    ("About", 130.0),
    ("Message", 620.0),
    ("Code", 230.0),
];
const MESSAGE: usize = 2;

/// A tab of one of the linked browsers.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct Tab {
    browser: u32,
    #[serde(flatten)]
    tab: BrowserTab,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct Shown {
    browser: u32,
    tab: u32,
    url: String,
    #[serde(flatten)]
    state: PageState,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Reply {
    browsers: Vec<Value>,
    tabs: Vec<Tab>,
    shown: Option<Shown>,
    notes: Vec<String>,
}

/// A value somebody asked to see.
#[derive(Default)]
struct Revealed {
    value: Option<Result<StateValue, String>>,
    asked: Option<Answer>,
}

#[derive(Default)]
pub(super) struct PageUi {
    got: Option<Reply>,
    /// Browser and tab picked; none: the page loaded last.
    picked: Option<(u32, u32)>,
    all_console: bool,
    selected: Option<StateKey>,
    values: BTreeMap<StateKey, Revealed>,
    asked: Option<Answer>,
    asked_at: Option<Instant>,
    error: Option<String>,
}

/// What was asked for in the table.
enum Do {
    Toggle(StateKey),
    Copy(String),
    Decode(String),
}

impl PageUi {
    fn request(&self) -> Value {
        json!({
            "browser": self.picked.map(|p| p.0),
            "tab": self.picked.map(|p| p.1),
            "all_console": self.all_console,
        })
    }

    fn shown(&self) -> Option<&Shown> {
        self.got.as_ref()?.shown.as_ref()
    }

    fn page(&self) -> Option<(u32, u32)> {
        self.shown().map(|s| (s.browser, s.tab))
    }

    /// Ask again now, and drop an answer to the question before.
    fn again(&mut self) {
        self.asked = None;
        self.asked_at = None;
    }

    /// Nothing shown stays in memory once the section is left.
    pub(super) fn forget(&mut self) {
        self.got = None;
        self.values.clear();
        self.error = None;
        self.again();
    }

    fn on_state(&mut self, got: Result<Value, String>) {
        let read = got.and_then(|v| {
            serde_json::from_value::<Reply>(v)
                .map_err(|e| format!("the answer could not be read: {e}"))
        });
        match read {
            Ok(r) => {
                let before = self.page();
                self.got = Some(r);
                self.error = None;
                if self.page() != before {
                    self.values.clear();
                }
                // What the page no longer keeps is not kept here either.
                let entries = self.got.as_ref().and_then(|g| g.shown.as_ref());
                let entries = entries.map_or(&[][..], |s| &s.state.entries);
                self.values
                    .retain(|k, _| entries.iter().any(|e| e.key == *k));
            }
            // The tab was closed, or does not answer: go on with the page
            // loaded last.
            Err(e) => {
                self.picked = None;
                self.got = None;
                self.values.clear();
                self.error = Some(e);
            }
        }
    }

    fn value(&self, key: &StateKey) -> Option<&StateValue> {
        self.values.get(key)?.value.as_ref()?.as_ref().ok()
    }
}

/// Where an entry is kept, in words. Only the storage of another origin than
/// the page's own (a frame's) is named with it.
fn place(k: &StateKey, page: &str) -> String {
    let area = match k.area {
        StateArea::LocalStorage => "localStorage",
        StateArea::SessionStorage => "sessionStorage",
        StateArea::Cookie => "cookie",
    };
    let own = page.strip_prefix(k.of.as_str());
    let own = own.is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']));
    if k.area != StateArea::Cookie && own {
        return area.into();
    }
    // A cookie for the whole site needs no path.
    let path = if k.path == "/" { "" } else { &k.path };
    format!("{area}, {}{path}", k.of)
}

/// What a cookie is protected by, and what it lacks.
fn flags(c: &CookieFlags) -> String {
    let mut out = Vec::new();
    out.push(if c.http_only {
        "HttpOnly"
    } else {
        "no HttpOnly"
    });
    out.push(if c.secure { "Secure" } else { "no Secure" });
    let same;
    if !c.same_site.is_empty() {
        same = format!("SameSite={}", c.same_site);
        out.push(&same);
    }
    out.join(", ")
}

fn hidden(size: u64) -> String {
    match size {
        0 => "(empty)".into(),
        n => format!("hidden, click to show ({n} bytes)"),
    }
}

/// On one line, and no longer than a row can show.
pub(super) fn one_line(s: &str) -> String {
    s.chars()
        .take(HOVER)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Why a message is listed, in words.
fn about(topics: &[String]) -> String {
    let words: Vec<&str> = topics
        .iter()
        .map(|t| match t.as_str() {
            "secret" => "secret",
            "internal" => "internal address",
            "policy" => "browser policy",
            "error" => "error",
            "debug" => "debug build",
            other => other,
        })
        .collect();
    words.join(", ")
}

fn entry_cells(e: &StateEntry, page: &str, r: Option<&Revealed>) -> [String; 4] {
    let value = match r {
        None => hidden(e.size),
        Some(r) => match &r.value {
            None => "asking the browser…".into(),
            Some(Ok(v)) => one_line(&v.value),
            Some(Err(why)) => format!("not shown: {why}"),
        },
    };
    [
        place(&e.key, page),
        e.key.name.clone(),
        e.cookie.as_ref().map(flags).unwrap_or_default(),
        value,
    ]
}

/// A table's titles and rows as wide as its columns need.
pub(super) fn wide(
    ui: &mut egui::Ui,
    salt: &str,
    cols: &[(&str, f32)],
    rows: impl FnOnce(&mut egui::Ui),
) {
    let total: f32 = cols.iter().map(|c| z(c.1)).sum();
    egui::ScrollArea::horizontal()
        .id_salt(salt)
        .auto_shrink(false)
        .show(ui, |ui| {
            ui.set_width(total.max(ui.available_width()));
            let size = egui::vec2(ui.available_width(), row_h());
            let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
            let color = ui.visuals().text_color();
            let titles: Vec<&str> = cols.iter().map(|c| c.0).collect();
            let font = crate::fonts::body(13.0);
            draw_cells(ui, rect, cols, &titles, &font, |_| color, None);
            rows(ui);
        });
}

fn entries(ui: &mut egui::Ui, p: &mut PageUi) -> Option<Do> {
    let mut act = None;
    let shown = p.got.as_ref()?.shown.as_ref()?;
    let (list, page) = (&shown.state.entries, shown.url.as_str());
    let (font, body) = (crate::fonts::code(12.5), ui.visuals().text_color());
    let weak = ui.visuals().weak_text_color();
    let at = list
        .iter()
        .position(|e| Some(&e.key) == p.selected.as_ref());
    let keys = crate::nav::ListNav::begin(ui, 0..list.len(), at);
    let mut picked = keys.pick;
    let keep = crate::panes::rows(ui, "browser-state", row_h());
    let mut area = keep.area(
        egui::ScrollArea::vertical()
            .id_salt("browser-state-rows")
            .auto_shrink(false),
    );
    if let Some(y) = keys.index.and_then(|i| {
        let step = row_h() + ui.spacing().item_spacing.y;
        crate::nav::reveal(keep.offset, ui.available_height(), i, step)
    }) {
        area = area.vertical_scroll_offset(y);
    }
    let selected_bg = ui.visuals().selection.bg_fill;
    let hover_bg = ui.visuals().widgets.hovered.weak_bg_fill;
    let shown = area.show_rows(ui, row_h(), list.len(), |ui, range| {
        for k in range {
            let e = &list[k];
            let size = egui::vec2(ui.available_width(), row_h());
            let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
            if p.selected.as_ref() == Some(&e.key) {
                ui.painter().rect_filled(rect, 2.0, selected_bg);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, 2.0, hover_bg);
            }
            let known = p.value(&e.key);
            let color = |i| match i == VALUE && known.is_none() {
                true => weak,
                false => body,
            };
            let cells = entry_cells(e, page, p.values.get(&e.key));
            let text = cells.each_ref().map(String::as_str);
            let under = draw_cells(ui, rect, &ENTRY_COLS, &text, &font, color, resp.hover_pos());
            if resp.clicked() {
                picked = Some(k);
                if under == Some(VALUE) && e.size > 0 {
                    act = Some(Do::Toggle(e.key.clone()));
                }
            }
            resp.context_menu(|ui| {
                let shown = p.values.contains_key(&e.key);
                let label = if shown { "Hide value" } else { "Show value" };
                if ui.button(label).clicked() {
                    act = Some(Do::Toggle(e.key.clone()));
                    ui.close();
                }
                // Only a value that is shown can be taken along.
                if let Some(v) = known {
                    if ui.button("Copy value").clicked() {
                        act = Some(Do::Copy(v.value.clone()));
                        ui.close();
                    }
                    if ui.button("Send to Decoder").clicked() {
                        act = Some(Do::Decode(v.value.clone()));
                        ui.close();
                    }
                }
                if ui.button("Copy name").clicked() {
                    act = Some(Do::Copy(e.key.name.clone()));
                    ui.close();
                }
            });
            let Some(i) = under.filter(|i| !cells[*i].is_empty()) else {
                continue;
            };
            resp.on_hover_ui(|ui| {
                ui.set_max_width(z(600.0));
                match known.filter(|_| i == VALUE) {
                    Some(v) => {
                        let start: String = v.value.chars().take(HOVER).collect();
                        let more = v.cut || start.len() < v.value.len();
                        ui.label(RichText::new(start).font(crate::fonts::code(12.5)));
                        if more {
                            ui.label(format!("… {} bytes in all", v.size));
                        }
                    }
                    None => {
                        ui.label(&cells[i]);
                    }
                }
            });
        }
    });
    keep.shown(ui, shown.state.clamped_offset().y);
    if let Some(k) = picked {
        p.selected = Some(list[k].key.clone());
    }
    act
}

fn console(ui: &mut egui::Ui, s: &PageState) {
    let font = crate::fonts::code(12.5);
    let body = ui.visuals().text_color();
    let keep = crate::panes::rows(ui, "browser-console-list", row_h());
    let area = keep.area(
        egui::ScrollArea::vertical()
            .id_salt("browser-console-rows")
            .auto_shrink(false),
    );
    let hover_bg = ui.visuals().widgets.hovered.weak_bg_fill;
    let shown = area.show_rows(ui, row_h(), s.console.len(), |ui, range| {
        for c in &s.console[range] {
            let size = egui::vec2(ui.available_width(), row_h());
            let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
            if resp.hovered() {
                ui.painter().rect_filled(rect, 2.0, hover_bg);
            }
            let level = match c.level.as_str() {
                "error" => RED,
                "warning" => AMBER,
                _ => body,
            };
            let from = c.stack.first().map(ToString::to_string);
            let times = match c.count {
                0 | 1 => String::new(),
                n => format!("×{n}  "),
            };
            let cells = [
                super::collaborator::clock(c.ts_ms),
                about(&c.about),
                format!("{times}{}", c.text),
                from.as_deref().map(short_code).unwrap_or_default(),
            ];
            let text = cells.each_ref().map(String::as_str);
            let color = |i| if i == MESSAGE { level } else { body };
            draw_cells(ui, rect, &CONSOLE_COLS, &text, &font, color, None);
            resp.context_menu(|ui| {
                if ui.button("Copy message").clicked() {
                    ui.ctx().copy_text(c.text.clone());
                    ui.close();
                }
            });
            resp.on_hover_ui(|ui| {
                ui.set_max_width(z(700.0));
                ui.label(&c.text);
                for f in &c.stack {
                    ui.label(RichText::new(f.to_string()).weak());
                }
            });
        }
    });
    keep.shown(ui, shown.state.clamped_offset().y);
}

impl App {
    fn page_load(&mut self, ctx: &egui::Context) {
        let p = &mut self.page;
        let page = p.page();
        let mut fresh = false;
        if let Some(got) = answer(&mut p.asked) {
            p.on_state(got);
            fresh = p.page().is_some() && p.page() == page;
        }
        for r in p.values.values_mut() {
            if let Some(got) = answer(&mut r.asked) {
                r.value = Some(got.and_then(|v| {
                    serde_json::from_value(v)
                        .map_err(|e| format!("the answer could not be read: {e}"))
                }));
            }
        }
        if self.conn != ConnState::Connected {
            return;
        }
        // Values on screen follow the page.
        if fresh && let Some((browser, tab)) = page {
            for (key, r) in &mut p.values {
                if r.asked.is_none() {
                    let req = json!({ "browser": browser, "tab": tab, "entry": key });
                    r.asked = Some(self.backend.page_value(req));
                }
            }
        }
        if p.asked.is_none() {
            let left = p.asked_at.and_then(|at| EVERY.checked_sub(at.elapsed()));
            match left.filter(|l| !l.is_zero()) {
                Some(left) => ctx.request_repaint_after(left),
                None => {
                    p.asked_at = Some(Instant::now());
                    p.asked = Some(self.backend.page_state(p.request()));
                }
            }
        }
    }

    /// Leaving the section, or the view, forgets what it showed.
    pub(super) fn page_state_tick(&mut self) {
        if (self.view != View::Browser || self.live.section != Section::PageState)
            && self.page.got.is_some()
        {
            self.page.forget();
        }
    }

    pub(super) fn page_state_view(&mut self, ui: &mut egui::Ui) {
        self.page_load(ui.ctx());
        self.page_bar(ui);
        if let Some(e) = &self.page.error {
            ui.label(RichText::new(e).color(RED));
        }
        let got = self.page.got.as_ref();
        for n in got.map_or(&[][..], |g| &g.notes) {
            ui.label(RichText::new(n).color(AMBER));
        }
        let Some(s) = self.page.shown() else {
            self.page_empty(ui);
            return;
        };
        for n in &s.state.notes {
            ui.label(RichText::new(n).color(AMBER));
        }
        crate::panes::Pane::bottom("browser-console")
            .resizable(true)
            .default_size(ui.available_height() * 0.4)
            .min_size(z(90.0))
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.page_console(ui);
            });
        let act = crate::panes::rest(ui, "browser-console", true, |ui| {
            let mut act = None;
            wide(ui, "browser-state-wide", &ENTRY_COLS, |ui| {
                act = entries(ui, &mut self.page);
            });
            act
        });
        match act {
            Some(Do::Toggle(key)) => self.page_toggle(key),
            Some(Do::Copy(text)) => ui.ctx().copy_text(text),
            Some(Do::Decode(text)) => {
                self.decoder.load(text.into_bytes(), None);
                self.view = View::Decoder;
            }
            None => {}
        }
    }

    fn page_toggle(&mut self, key: StateKey) {
        if self.page.values.remove(&key).is_some() {
            return;
        }
        if let Some((browser, tab)) = self.page.page() {
            let req = json!({ "browser": browser, "tab": tab, "entry": key });
            let r = Revealed {
                value: None,
                asked: Some(self.backend.page_value(req)),
            };
            self.page.values.insert(key, r);
        }
    }

    fn page_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            self.open_browser_button(ui);
            let p = &mut self.page;
            let Some(got) = p.got.as_ref().filter(|g| !g.tabs.is_empty()) else {
                return;
            };
            ui.separator();
            let many = got.browsers.len() > 1;
            let name = |t: &Tab| {
                let title = match t.tab.title.as_str() {
                    "" => &t.tab.url,
                    title => title,
                };
                let title: String = title.chars().take(60).collect();
                match many {
                    true => format!("Browser {}, tab {}: {title}", t.browser, t.tab.tab),
                    false => format!("Tab {}: {title}", t.tab.tab),
                }
            };
            let last = "The page loaded last";
            let picked = got
                .tabs
                .iter()
                .find(|t| Some((t.browser, t.tab.tab)) == p.picked);
            let mut pick = p.picked;
            egui::ComboBox::from_id_salt("browser-state-tab")
                .selected_text(picked.map_or(last.to_string(), name))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut pick, None, last);
                    for t in &got.tabs {
                        ui.selectable_value(&mut pick, Some((t.browser, t.tab.tab)), name(t))
                            .on_hover_text(&t.tab.url);
                    }
                });
            if let Some(s) = &got.shown {
                let n = s.state.entries.len() as u64;
                let count = match s.state.more_entries {
                    0 => format!("{n} kept by this page"),
                    more => format!("the first {n} of {} kept by this page", n + more),
                };
                ui.label(RichText::new(count).weak());
                ui.add(egui::Label::new(RichText::new(&s.url).weak()).truncate())
                    .on_hover_text(&s.url);
            }
            if pick != p.picked {
                p.picked = pick;
                p.values.clear();
                p.again();
            }
        });
    }

    fn page_empty(&self, ui: &mut egui::Ui) {
        ui.add_space(z(8.0));
        let Some(got) = &self.page.got else {
            return;
        };
        ui.label(match got.browsers.is_empty() {
            true => "No linked browser is open.",
            false => "The linked browser has no page open.",
        });
        ui.label(
            RichText::new(
                "Open the browser and use the site. The page's localStorage, sessionStorage and cookies are listed \
                 here, with what it wrote to the console that matters for security. Values stay hidden until you \
                 click them. Nothing here is saved in the project.",
            )
            .weak(),
        );
    }

    fn page_console(&mut self, ui: &mut egui::Ui) {
        let p = &mut self.page;
        let mut all = p.all_console;
        let Some(s) = p.got.as_ref().and_then(|g| g.shown.as_ref()) else {
            return;
        };
        let s = &s.state;
        ui.horizontal_wrapped(|ui| {
            ui.strong("Console");
            let label = match s.quiet_console {
                0 => "Show every message".to_string(),
                n => format!("Show every message ({n} more)"),
            };
            ui.checkbox(&mut all, label).on_hover_text(
                "Off, only what matters for security is listed: secrets, internal addresses, blocked by a \
                 browser policy, errors and debug builds. Secrets in a message are never shown whole.",
            );
            if s.more_console > 0 {
                let text = format!("{} older messages were let go", s.more_console);
                ui.label(RichText::new(text).weak());
            }
        });
        if s.console.is_empty() {
            ui.label(RichText::new("Nothing that matters for security so far.").weak());
        } else {
            wide(ui, "browser-console-wide", &CONSOLE_COLS, |ui| {
                console(ui, s);
            });
        }
        if all != p.all_console {
            p.all_console = all;
            p.again();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(tab: u32, names: &[&str]) -> Value {
        let entries: Vec<Value> = names
            .iter()
            .map(|n| json!({ "area": "local_storage", "of": "https://a.test", "path": "", "name": n, "size": 9 }))
            .collect();
        json!({
            "browsers": [{ "browser": 1, "name": "Chrome" }],
            "tabs": [{ "browser": 1, "tab": tab, "url": "https://a.test/", "title": "A", "loaded_ms": 5 }],
            "shown": {
                "browser": 1, "tab": tab, "url": "https://a.test/", "title": "A",
                "entries": entries, "more_entries": 0, "quiet_console": 4,
                "console": [{ "ts_ms": 1, "level": "error", "text": "x", "count": 2, "about": ["secret", "error"] }],
            },
            "notes": [],
        })
    }

    fn known(text: &str) -> Revealed {
        Revealed {
            value: Some(Ok(StateValue::of(text.into()))),
            asked: None,
        }
    }

    #[test]
    fn shown_values_go_with_their_entry_and_their_page() {
        let mut p = PageUi::default();
        p.on_state(Ok(reply(1, &["a", "b"])));
        assert_eq!(p.page(), Some((1, 1)));
        let keys: Vec<StateKey> = p
            .shown()
            .unwrap()
            .state
            .entries
            .iter()
            .map(|e| e.key.clone())
            .collect();
        for k in &keys {
            p.values.insert(k.clone(), known("v"));
        }
        // The page dropped `b`.
        p.on_state(Ok(reply(1, &["a"])));
        assert!(p.value(&keys[0]).is_some() && p.value(&keys[1]).is_none());
        // Another tab with an entry of the same name.
        p.on_state(Ok(reply(2, &["a"])));
        assert!(p.values.is_empty());
        // A tab that is gone gives way to the page loaded last.
        p.picked = Some((1, 2));
        assert_eq!(p.request()["tab"], 2);
        p.values.insert(keys[0].clone(), known("v"));
        p.on_state(Err("closed".into()));
        assert_eq!((p.picked, p.page(), p.values.len()), (None, None, 0));
        assert_eq!(p.request()["tab"], Value::Null);
        assert!(p.error.is_some());
    }

    #[test]
    fn a_row_hides_its_value_until_it_was_asked_for() {
        let e: StateEntry = serde_json::from_value(json!({
            "area": "cookie", "of": ".a.test", "path": "/", "name": "sid", "size": 5,
            "cookie": { "http_only": true, "same_site": "Lax" },
        }))
        .unwrap();
        let c = entry_cells(&e, "https://a.test/x", None);
        assert_eq!(
            c,
            [
                "cookie, .a.test",
                "sid",
                "HttpOnly, no Secure, SameSite=Lax",
                "hidden, click to show (5 bytes)"
            ]
        );
        assert_eq!(
            entry_cells(&e, "https://a.test/x", Some(&known("a\nb")))[VALUE],
            "a b"
        );
        assert!(
            entry_cells(&e, "https://a.test/x", Some(&Revealed::default()))[VALUE]
                .contains("asking")
        );
        let r = Revealed {
            value: Some(Err("gone".into())),
            asked: None,
        };
        assert!(entry_cells(&e, "https://a.test/x", Some(&r))[VALUE].ends_with("gone"));
        assert_eq!(hidden(0), "(empty)");
        let own = |of: &str, page: &str| {
            let k = json!({ "area": "local_storage", "of": of, "path": "", "name": "a" });
            place(&serde_json::from_value(k).unwrap(), page)
        };
        assert_eq!(own("https://a.test", "https://a.test/x"), "localStorage");
        for other in ["https://a.test.evil/", "https://a.test:8443/", ""] {
            let shown = own("https://a.test", other);
            assert_eq!(shown, "localStorage, https://a.test");
        }
    }

    #[test]
    fn topics_are_told_in_words() {
        let t = ["secret", "internal", "new"].map(String::from);
        assert_eq!(about(&t), "secret, internal address, new");
    }
}
