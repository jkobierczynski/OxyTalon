//! The Browser view: what pages of a linked managed browser did with text
//! from outside them while a person browsed (`ListDomLeads`). A lead is not
//! a finding; a DOM scan of its page, started from here, is what confirms it. Its other
//! sections are in `page_state.rs` (what an open page holds) and `pauses.rs`
//! (pages that stop before a request).

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use egui::{Color32, RichText, Sense};
use oxytalon_model::DomLead;
use serde::Deserialize;
use serde_json::{Value, json};

use super::history::short_code;
use super::sent_by::{Offers, OpenCode, SentBy};
use super::{AMBER, App, RED, View};
use crate::client::{CodeOf, ConnState};
use crate::panes::z;

/// Leads asked for, the daemon's most in one call.
const LIST: u32 = 1000;
/// Between two lists while pages keep reporting.
const PAUSE: Duration = Duration::from_millis(500);
/// Column titles and widths at 100%; the last takes what is left.
const COLS: [(&str, f32); 6] = [
    ("Last seen", 76.0),
    ("Text from", 170.0),
    ("Ended up in", 120.0),
    ("Value", 300.0),
    ("Code", 230.0),
    ("Page", 260.0),
];

pub(super) type Answer = Receiver<Result<Value, String>>;

/// A lead as the daemon lists it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct Row {
    id: i64,
    #[serde(flatten)]
    lead: DomLead,
    code: String,
    count: u64,
    first_ms: i64,
    last_ms: i64,
}

/// What the view shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Section {
    #[default]
    Leads,
    PageState,
    Pauses,
}

#[derive(Default)]
pub(super) struct BrowserUi {
    pub(super) section: Section,
    rows: Vec<Row>,
    total: u64,
    /// As typed: any part of the page, the name, the value or the code.
    text: String,
    tab: Option<u32>,
    /// This lead alone, opened from a search.
    only: Option<i64>,
    /// The tabs seen in any list so far.
    tabs: Vec<u32>,
    selected: Option<i64>,
    /// New leads since the view was last shown.
    pub(super) unseen: usize,
    /// What is listed is no longer what the daemon has or the filter asks.
    fresh: bool,
    asked_at: Option<Instant>,
    asked: Option<Answer>,
    error: Option<String>,
    clearing: Option<Answer>,
    confirm_clear: bool,
    code: SentBy,
}

impl BrowserUi {
    fn request(&self) -> Value {
        match self.only {
            Some(id) => json!({ "id": id }),
            None => json!({ "text": self.text.trim(), "tab": self.tab, "limit": LIST }),
        }
    }

    fn on_list(&mut self, v: Value) {
        self.total = v["total"].as_u64().unwrap_or(0);
        match serde_json::from_value::<Vec<Row>>(v["leads"].clone()) {
            Ok(rows) => {
                self.rows = rows;
                self.error = None;
            }
            Err(e) => self.error = Some(format!("the answer could not be read: {e}")),
        }
        for r in &self.rows {
            if r.lead.tab > 0 && !self.tabs.contains(&r.lead.tab) {
                self.tabs.push(r.lead.tab);
            }
        }
        self.tabs.sort_unstable();
        if self.selected.is_none() || self.current().is_none() {
            self.selected = self.rows.first().map(|r| r.id);
        }
    }

    fn current(&self) -> Option<&Row> {
        self.rows.iter().find(|r| Some(r.id) == self.selected)
    }

    fn filtered(&self) -> bool {
        self.only.is_some() || self.tab.is_some() || !self.text.trim().is_empty()
    }
}

pub(super) fn answer(rx: &mut Option<Answer>) -> Option<Result<Value, String>> {
    let r = match rx.as_ref()?.try_recv() {
        Ok(r) => r,
        Err(TryRecvError::Empty) => return None,
        Err(TryRecvError::Disconnected) => Err("the daemon did not answer".into()),
    };
    *rx = None;
    Some(r)
}

/// Where a text came from, in words.
fn origin(l: &DomLead) -> String {
    let what = match l.source.as_str() {
        "query" => "address, ?",
        "fragment" => "address, #",
        "window_name" => return "window.name".into(),
        "referrer" => return "referrer".into(),
        "message" => "message ",
        "storage" => "storage ",
        other => other,
    };
    format!("{what}{}", l.name).trim_end().to_string()
}

/// What becomes of a text there. Unknown calls get no words of ours.
fn effect(sink: &str) -> &'static str {
    match sink {
        "eval" | "script.text" => "The browser runs this as code.",
        "script.src" => "The browser loads this address as code.",
        "location" | "window.open" => "The browser goes to this address.",
        "createContextualFragment" | "iframe.srcdoc" => "The browser reads this as HTML.",
        s if s.contains("HTML") || s.starts_with("document.write") => {
            "The browser reads this as HTML."
        }
        s if [".href", ".src", ".data", "action"]
            .iter()
            .any(|e| s.ends_with(e)) =>
        {
            "The browser uses this as an address."
        }
        _ => "",
    }
}

/// The cells of a row, as in [`COLS`].
fn cells(r: &Row) -> [String; 6] {
    let value = match r.lead.source.as_str() {
        "storage" => "(not kept)".to_string(),
        _ => r.lead.value.clone(),
    };
    let times = if r.count > 1 {
        format!("  ×{}", r.count)
    } else {
        String::new()
    };
    [
        super::collaborator::clock(r.last_ms),
        origin(&r.lead),
        r.lead.sink.clone(),
        value,
        short_code(&r.code),
        format!("{}{times}", r.lead.page_place()),
    ]
}

pub(super) fn row_h() -> f32 {
    z(20.0)
}

/// One line of cells under the titles `cols`, cut at their columns; gives the cell's index under
/// the pointer.
pub(super) fn draw_cells(
    ui: &egui::Ui,
    rect: egui::Rect,
    cols: &[(&str, f32)],
    cells: &[&str],
    font: &egui::FontId,
    color: impl Fn(usize) -> Color32,
    pointer: Option<egui::Pos2>,
) -> Option<usize> {
    let mut x = rect.left() + 4.0;
    let mut under = None;
    for (i, text) in cells.iter().enumerate() {
        let right = match i + 1 == cols.len() {
            true => rect.right().max(x + z(cols[i].1)),
            false => x + z(cols[i].1),
        };
        let cell = egui::Rect::from_min_max(
            egui::pos2(x, rect.top()),
            egui::pos2(right - z(8.0), rect.bottom()),
        );
        x = right;
        if pointer.is_some_and(|p| cell.x_range().contains(p.x)) {
            under = Some(i);
        }
        ui.painter()
            .with_clip_rect(cell.intersect(ui.clip_rect()))
            .text(
                cell.left_center(),
                egui::Align2::LEFT_CENTER,
                text,
                font.clone(),
                color(i),
            );
    }
    under
}

fn table(ui: &mut egui::Ui, b: &mut BrowserUi) {
    let total: f32 = COLS.iter().map(|c| z(c.1)).sum();
    egui::ScrollArea::horizontal()
        .id_salt("browser-leads-wide")
        .auto_shrink(false)
        .show(ui, |ui| {
            ui.set_width(total.max(ui.available_width()));
            let size = egui::vec2(ui.available_width(), row_h());
            let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
            let color = ui.visuals().text_color();
            let titles = COLS.map(|c| c.0);
            draw_cells(
                ui,
                rect,
                &COLS,
                &titles,
                &crate::fonts::body(13.0),
                |_| color,
                None,
            );
            rows(ui, b, color);
        });
}

fn rows(ui: &mut egui::Ui, b: &mut BrowserUi, color: Color32) {
    let font = crate::fonts::code(12.5);
    let at = b.rows.iter().position(|r| Some(r.id) == b.selected);
    let keys = crate::nav::ListNav::begin(ui, 0..b.rows.len(), at);
    let mut picked = keys.pick;
    let keep = crate::panes::rows(ui, "browser-leads", row_h());
    let mut area = keep.area(
        egui::ScrollArea::vertical()
            .id_salt("browser-leads-rows")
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
    let shown = area.show_rows(ui, row_h(), b.rows.len(), |ui, range| {
        for k in range {
            let row = &b.rows[k];
            let size = egui::vec2(ui.available_width(), row_h());
            let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
            if b.selected == Some(row.id) {
                ui.painter().rect_filled(rect, 2.0, selected_bg);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, 2.0, hover_bg);
            }
            let cells = cells(row);
            let text = cells.each_ref().map(String::as_str);
            let under = draw_cells(ui, rect, &COLS, &text, &font, |_| color, resp.hover_pos());
            if resp.clicked() {
                picked = Some(k);
            }
            let full = match under {
                Some(4) => &row.code,
                Some(5) => &row.lead.page,
                Some(i) => &cells[i],
                None => continue,
            };
            if !full.is_empty() {
                resp.on_hover_text(full);
            }
        }
    });
    keep.shown(ui, shown.state.clamped_offset().y);
    if let Some(k) = picked {
        b.selected = Some(b.rows[k].id);
    }
}

impl App {
    /// The daemon has new leads, or was told to forget them.
    pub(super) fn browser_leads_changed(&mut self, new: u64) {
        self.live.fresh = false;
        if self.view != View::Browser {
            let new = usize::try_from(new).unwrap_or(0);
            self.live.unseen = self.live.unseen.saturating_add(new);
        }
    }

    /// Show one lead, from a search.
    pub(super) fn open_lead(&mut self, id: i64) {
        self.view = View::Browser;
        self.live.section = Section::Leads;
        self.live.only = Some(id);
        self.live.selected = Some(id);
        self.live.fresh = false;
        self.live.asked = None;
        self.live.asked_at = None;
    }

    fn browser_load(&mut self, ctx: &egui::Context) {
        let b = &mut self.live;
        b.unseen = 0;
        match answer(&mut b.asked) {
            Some(Ok(v)) => b.on_list(v),
            Some(Err(e)) => b.error = Some(e),
            None => {}
        }
        match answer(&mut b.clearing) {
            Some(Ok(_)) => {
                *b = BrowserUi {
                    section: b.section,
                    ..Default::default()
                };
            }
            Some(Err(e)) => b.error = Some(e),
            None => {}
        }
        if b.fresh || b.asked.is_some() || self.conn != ConnState::Connected {
            return;
        }
        if let Some(left) = b
            .asked_at
            .and_then(|at| PAUSE.checked_sub(at.elapsed()))
            .filter(|left| !left.is_zero())
        {
            ctx.request_repaint_after(left);
            return;
        }
        b.fresh = true;
        b.asked_at = Some(Instant::now());
        b.asked = Some(self.backend.dom_leads(false, b.request()));
    }

    pub(super) fn browser_view(&mut self, ui: &mut egui::Ui) {
        self.browser_load(ui.ctx());
        ui.horizontal(|ui| {
            let leads = match self.live.total {
                0 => "Live DOM".to_string(),
                n => format!("Live DOM ({n})"),
            };
            ui.selectable_value(&mut self.live.section, Section::Leads, leads)
                .on_hover_text("What pages did with text from outside them");
            ui.selectable_value(&mut self.live.section, Section::PageState, "Page state")
                .on_hover_text("What the open page keeps in storage and cookies, and its console");
            let pauses = match self.pauses.stopped() {
                0 => RichText::new("Pauses"),
                // Amber cannot be read on the selected tab's colour.
                n if self.live.section == Section::Pauses => RichText::new(format!("Pauses ({n})")),
                n => RichText::new(format!("Pauses ({n})")).color(AMBER),
            };
            ui.selectable_value(&mut self.live.section, Section::Pauses, pauses)
                .on_hover_text(
                    "Stop a page before it sends a request, and read what its code holds",
                );
        });
        match self.live.section {
            Section::Leads => {}
            Section::PageState => return self.page_state_view(ui),
            Section::Pauses => return self.pauses_view(ui),
        }
        self.browser_bar(ui);
        if let Some(e) = &self.live.error {
            ui.label(RichText::new(e).color(RED));
        }
        if self.live.rows.is_empty() {
            self.browser_empty(ui);
            return;
        }
        crate::panes::Pane::bottom("browser-lead")
            .resizable(true)
            .default_size(ui.available_height() * 0.5)
            .min_size(z(120.0))
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.browser_lead(ui);
            });
        crate::panes::rest(ui, "browser-lead", true, |ui| table(ui, &mut self.live));
    }

    pub(super) fn open_browser_button(&mut self, ui: &mut egui::Ui) {
        let connected = self.conn == ConnState::Connected;
        let can = connected && self.modules.has_action("browser.open");
        if ui
            .add_enabled(can, egui::Button::new("Open browser"))
            .on_hover_text("The managed browser, linked: it tells OxyTalon what its pages do")
            .clicked()
        {
            self.open_managed_browser();
        }
    }

    fn browser_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            self.open_browser_button(ui);
            ui.separator();
            let b = &mut self.live;
            let mut changed = false;
            if let Some(id) = b.only {
                ui.label(format!("Lead #{id}"));
                if ui.button("Show all").clicked() {
                    b.only = None;
                    changed = true;
                }
            } else {
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut b.text)
                            .hint_text("page, name, value or code")
                            .desired_width(z(240.0)),
                    )
                    .changed();
                if b.tabs.len() > 1 || b.tab.is_some() {
                    let shown = b.tab.map_or("All tabs".into(), |t| format!("Tab {t}"));
                    egui::ComboBox::from_id_salt("browser-tab")
                        .selected_text(shown)
                        .show_ui(ui, |ui| {
                            changed |= ui.selectable_value(&mut b.tab, None, "All tabs").changed();
                            for t in b.tabs.clone() {
                                changed |= ui
                                    .selectable_value(&mut b.tab, Some(t), format!("Tab {t}"))
                                    .changed();
                            }
                        });
                }
            }
            if changed {
                b.fresh = false;
            }
            let n = b.rows.len() as u64;
            let text = match b.total {
                1 => "1 lead".to_string(),
                t if t > n => format!("the last {n} of {t} leads; filter to see others"),
                t => format!("{t} leads"),
            };
            ui.label(RichText::new(text).weak());
            if b.rows.is_empty() {
                b.confirm_clear = false;
            } else if b.confirm_clear {
                let sure = RichText::new("Forget every lead").color(RED);
                if ui.button(sure).clicked() {
                    b.confirm_clear = false;
                    b.clearing = Some(self.backend.dom_leads(true, json!({})));
                }
                if ui.button("Cancel").clicked() {
                    b.confirm_clear = false;
                }
            } else if ui.button("Clear…").clicked() {
                b.confirm_clear = true;
            }
        });
    }

    fn browser_empty(&self, ui: &mut egui::Ui) {
        ui.add_space(z(8.0));
        if self.live.asked.is_some() || self.live.error.is_some() {
            return;
        }
        if self.live.filtered() {
            ui.label(RichText::new("No lead matches the filter.").weak());
            return;
        }
        ui.label("Nothing risky seen yet.");
        ui.label(
            RichText::new(
                "Open the browser and use the site. When a page takes text from outside itself (its address, \
                 a message from another window, storage) and turns it into HTML, code or an address to go to, \
                 it is listed here with the code that did it. Nothing is tried on the page.",
            )
            .weak(),
        );
    }

    fn browser_lead(&mut self, ui: &mut egui::Ui) {
        let Some(row) = self.live.current().cloned() else {
            return;
        };
        let l = &row.lead;
        let mut scan = false;
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("{} → {}", origin(l), l.sink));
            ui.label(effect(&l.sink));
        });
        ui.horizontal_wrapped(|ui| {
            let on = self.modules.has_action("dom.scan_flow");
            scan = ui
                .add_enabled(on, egui::Button::new("DOM scan this page…"))
                .on_hover_text(
                    "Loads the page in a browser of its own and tries whether it is a real hole",
                )
                .on_disabled_hover_text(
                    "Switch on the DOM security module first (Project > Modules)",
                )
                .clicked();
            ui.label(
                RichText::new("A lead, not a finding: the DOM scan confirms it.").color(AMBER),
            );
            if row.count > 1 {
                ui.label(RichText::new(format!("seen {} times", row.count)).weak());
            }
            if l.tab > 0 {
                ui.label(RichText::new(format!("tab {}", l.tab)).weak());
            }
        });
        egui::Grid::new("browser-lead-facts")
            .num_columns(2)
            .spacing([z(12.0), z(2.0)])
            .show(ui, |ui| {
                ui.label(RichText::new("Page").weak());
                ui.add(egui::Label::new(&l.page).truncate());
                ui.end_row();
                ui.label(RichText::new("Value").weak());
                if l.source == "storage" {
                    ui.label(RichText::new("not kept: storage holds sessions and tokens").weak());
                } else {
                    let value = RichText::new(&l.value).font(crate::fonts::code(12.5));
                    ui.add(egui::Label::new(value).truncate());
                }
                ui.end_row();
            });
        let mut open: Option<OpenCode> = None;
        if l.stack.is_empty() {
            ui.label(RichText::new("The browser did not say which code did it.").weak());
        } else {
            let offers = Offers::of(&self.modules);
            let of = CodeOf::Lead(row.id);
            self.live
                .code
                .calls(ui, of, &l.stack, &self.backend, offers, &mut open);
        }
        if scan {
            self.open_dom_url(l.page.clone());
        }
        self.open_code(open);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lead(id: i64, source: &str, sink: &str) -> Value {
        json!({
            "id": id, "page": "https://a.test/cart?q=1#x", "tab": 2, "source": source,
            "name": "q", "sink": sink, "value": "<b>1</b>", "stack": [],
            "code": "show (https://a.test/app.js:3:7)", "count": 3, "first_ms": 1, "last_ms": 2,
        })
    }

    #[test]
    fn a_list_is_read_and_keeps_the_selection() {
        let mut b = BrowserUi::default();
        b.on_list(json!({ "leads": [lead(5, "query", "innerHTML"), lead(4, "storage", "eval")], "total": 9 }));
        assert_eq!((b.rows.len(), b.total, b.selected), (2, 9, Some(5)));
        assert_eq!(b.tabs, [2]);
        let c = cells(&b.rows[0]);
        assert_eq!(
            (c[1].as_str(), c[3].as_str(), c[5].as_str()),
            ("address, ?q", "<b>1</b>", "https://a.test/cart  ×3")
        );
        assert_eq!(cells(&b.rows[1])[3], "(not kept)");
        b.selected = Some(4);
        b.on_list(
            json!({ "leads": [lead(6, "query", "eval"), lead(4, "storage", "eval")], "total": 2 }),
        );
        assert_eq!(b.selected, Some(4));
        // The one selected is gone: the newest takes its place.
        b.on_list(json!({ "leads": [lead(7, "query", "eval")], "total": 1 }));
        assert_eq!(b.selected, Some(7));
        b.on_list(json!({ "leads": 3 }));
        assert!(b.error.is_some() && b.rows.len() == 1);
    }

    #[test]
    fn the_filter_becomes_the_request() {
        let mut b = BrowserUi {
            text: " cart ".into(),
            tab: Some(2),
            ..Default::default()
        };
        assert_eq!(
            b.request(),
            json!({ "text": "cart", "tab": 2, "limit": LIST })
        );
        b.only = Some(8);
        assert_eq!(b.request(), json!({ "id": 8 }));
    }

    #[test]
    fn the_words_say_where_a_text_came_from_and_goes() {
        let l = |source: &str, name: &str| {
            origin(&DomLead {
                source: source.into(),
                name: name.into(),
                ..Default::default()
            })
        };
        assert_eq!(l("fragment", ""), "address, #");
        assert_eq!(l("window_name", ""), "window.name");
        assert_eq!(l("message", "say"), "message say");
        assert!(effect("innerHTML").contains("HTML"));
        assert!(effect("a.href").contains("address"));
        assert!(effect("script.src").contains("as code"));
        assert!(effect("eval").contains("code"));
        assert_eq!(effect("made-up"), "");
    }
}
